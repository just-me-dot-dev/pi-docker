#!/usr/bin/env -S uv run

"""
Tests for the data loss prevention rules.
"""

import json

import pytest

from pi_gate.detect.dlp import Masker, placeholder, valid_card, valid_iban

# Fake secrets in the formats of the real ones
SECRETS: dict[str, str] = {
	"anthropic-key": "sk-ant-api03-" + "a1B2" * 20,
	"openrouter-key": "sk-or-v1-" + "0123456789abcdef" * 4,
	"openai-key": "sk-proj-" + "Zx9_" * 12,
	"github-token": "ghp_" + "A1b2C3d4E5" * 4,
	"aws-access-key": "AKIA" + "ABCDEFGHIJ234567",
	"google-api-key": "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
	"stripe-key": "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
	"jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fw",
	"iban": "DE89 3704 0044 0532 0130 00",
	"card": "4111 1111 1111 1111",
	"email": "jane.doe@example.com",
	"phone": "+49 30 1234 5678",
	"ipv4": "192.0.2.12",
}


def mask(text: str) -> tuple[str, list[str]]:
	"""
	This function masks text with every category and returns the kinds found.
	"""
	masked, findings = Masker().mask(text)
	return masked, [f.kind for f in findings]


@pytest.mark.parametrize("kind", sorted(SECRETS))
def test_each_kind_is_masked(kind: str) -> None:
	"""
	Every kind is found in plain text and replaced by its placeholder.
	"""
	secret: str = SECRETS[kind]
	masked, kinds = mask(f"value: {secret} end")
	assert kinds == [kind]
	assert secret not in masked
	assert placeholder(kind, secret) in masked


def test_inside_json_after_an_escaped_newline() -> None:
	"""
	A key at the start of a line in a JSON-encoded file is still found, and
	the JSON stays valid.
	"""
	secret: str = SECRETS["openai-key"]
	body: str = json.dumps({"content": f"line one\n{secret}\nline three"})
	masked, kinds = mask(body)
	assert kinds == ["openai-key"]
	assert secret not in json.loads(masked)["content"]


def test_private_key_block() -> None:
	"""
	A PEM private key is masked as one block, also with escaped newlines.
	"""
	pem: str = (
		"-----BEGIN OPENSSH PRIVATE KEY-----\\nb3BlbnNzaC1r\\n"
		"-----END OPENSSH PRIVATE KEY-----"
	)
	masked, kinds = mask(f'{{"text": "{pem}"}}')
	assert kinds == ["private-key"]
	assert "b3BlbnNzaC1r" not in masked


def test_no_match_inside_base64_data() -> None:
	"""
	Key-like text inside a long base64 blob, such as an image, is left alone.
	"""
	blob: str = "iVBORw0KGgo" + "AKIAABCDEFGHIJ234567" + "QmFzZTY0"
	assert mask(blob)[1] == []


def test_same_secret_same_placeholder() -> None:
	"""
	The same value always gets the same placeholder.
	"""
	secret: str = SECRETS["anthropic-key"]
	first, _ = mask(secret)
	second, _ = mask(f"again {secret}")
	assert first in second


def test_masked_text_is_not_masked_again() -> None:
	"""
	Masking is idempotent, so a conversation can be masked on every request.
	"""
	once, _ = mask(" ".join(SECRETS.values()))
	twice, kinds = mask(once)
	assert twice == once
	assert kinds == []


def test_values_to_keep() -> None:
	"""
	Values passed as keep are not masked.
	"""
	secret: str = SECRETS["google-api-key"]
	masked, findings = Masker().mask(f"?key={secret}", frozenset({secret}))
	assert masked == f"?key={secret}"
	assert findings == []


@pytest.mark.parametrize(
	"text",
	[
		"version 1.2.3.4.5",
		"pi 1.6.1",
		"ip 999.1.1.1",
		"localhost 127.0.0.1 and 0.0.0.0",
		"DE00 0000 0000 0000 0000 00",
		"order 1234 5678 9012 3456",
		"call 0800 123",
	],
)
def test_false_matches_are_rejected(text: str) -> None:
	"""
	Versions, invalid addresses and numbers without a valid checksum are kept.
	"""
	assert mask(text)[1] == []


def test_neighbours_are_not_swallowed() -> None:
	"""
	An IBAN next to a card number, and a phone number next to an IP address,
	are each found on their own.
	"""
	text: str = " ".join(SECRETS[k] for k in ("iban", "card", "phone", "ipv4"))
	assert sorted(mask(text)[1]) == ["card", "iban", "ipv4", "phone"]


def test_categories_can_be_turned_off() -> None:
	"""
	Only the enabled categories are masked.
	"""
	text: str = f"{SECRETS['ipv4']} {SECRETS['email']} {SECRETS['github-token']}"
	_, findings = Masker(("keys",)).mask(text)
	assert [f.kind for f in findings] == ["github-token"]


def test_unknown_category() -> None:
	"""
	An unknown category is an error, not silently ignored.
	"""
	with pytest.raises(ValueError):
		Masker(("secrets",))


def test_checksums() -> None:
	"""
	The IBAN and card checks accept valid and reject altered numbers.
	"""
	assert valid_iban("GB82 WEST 1234 5698 7654 32")
	assert not valid_iban("GB82 WEST 1234 5698 7654 33")
	assert valid_card("5555555555554444")
	assert not valid_card("5555555555554445")


@pytest.mark.parametrize("kind", ["email", "ipv4", "card", "phone"])
@pytest.mark.parametrize("escape", ["\n", "\t", "\r"])
def test_json_stays_valid_after_an_escape(kind: str, escape: str) -> None:
	"""
	A value right after a JSON escape is masked without cutting the escape,
	so the body stays valid JSON.
	"""
	secret: str = SECRETS[kind]
	body: str = json.dumps({"content": f"first{escape}{secret} end"})
	masked, kinds = mask(body)
	assert kinds == [kind]
	assert secret not in json.loads(masked)["content"]


def test_json_stays_valid_after_a_unicode_escape() -> None:
	"""
	An email that follows a non-ASCII letter is masked without cutting the
	\\u escape in front of it.
	"""
	body: str = json.dumps({"content": "Ren\u00e9mile@example.com"})
	masked, _ = mask(body)
	json.loads(masked)


def test_literal_backslash_does_not_hide_a_key() -> None:
	"""
	A key after a literal backslash, as in a Windows path, is still masked.
	"""
	secret: str = SECRETS["openai-key"]
	body: str = json.dumps({"content": f"C:\\keys\\{secret}"})
	masked, kinds = mask(body)
	assert kinds == ["openai-key"]
	assert secret not in json.loads(masked)["content"]


@pytest.mark.parametrize(
	"target",
	[
		"git@code.home:nnxms/just-me.dev.git",
		"git@github.com:org/repo.git",
		"ssh://git@code.home/nnxms/repo.git",
		"deploy@host.example.org:srv/app",
	],
)
def test_git_and_ssh_targets_are_kept(target: str) -> None:
	"""
	Server targets are not personal data and stay readable for the agent.
	"""
	body: str = json.dumps({"content": f"origin\t{target} (fetch)"})
	masked, kinds = mask(body)
	assert kinds == []
	assert json.loads(masked)["content"].endswith(f"{target} (fetch)")


@pytest.mark.parametrize(
	"text",
	[
		"jane.doe@example.com: hello",
		"jane.doe@example.com:8080",
		"mail jane.doe@example.com now",
	],
)
def test_real_emails_next_to_a_colon_are_masked(text: str) -> None:
	"""
	An address followed by a colon without a path is still an email.
	"""
	assert mask(text)[1] == ["email"]
