#!/usr/bin/env -S uv run

"""
Tests for provider pinning.
"""

import base64
import hashlib
import json
from pathlib import Path

from pi_gate.detect.credentials import CredentialStore, collect_strings, extract

OWN: str = "sk-ant-oat01-" + "own" * 10
REFRESH: str = "sk-ant-ort01-" + "ref" * 10
FOREIGN: str = "sk-ant-api03-" + "evil" * 10


def store_with_login(tmp_path: Path) -> CredentialStore:
	"""
	This function returns a store that learned an OAuth login from auth.json.
	"""
	auth: Path = tmp_path / "auth.json"
	login: dict[str, object] = {
		"type": "oauth",
		"access": OWN,
		"refresh": REFRESH,
		"expires": 1,
	}
	auth.write_text(json.dumps({"anthropic": login}))
	store: CredentialStore = CredentialStore()
	store.load_auth_file(auth)
	return store


def test_collect_strings_skips_short_values() -> None:
	"""
	Only strings long enough to be credentials are collected.
	"""
	assert collect_strings({"a": [OWN, "oauth"], "b": {"c": 12}}) == {OWN}


def test_extract_from_headers_and_query() -> None:
	"""
	Bearer tokens, key headers, Basic passwords and URL keys are extracted.
	"""
	basic: str = base64.b64encode(b"user:" + FOREIGN.encode()).decode()
	assert extract({"authorization": f"Bearer {OWN}"}, {}) == [OWN]
	assert extract({"x-api-key": FOREIGN}, {}) == [FOREIGN]
	assert extract({"authorization": f"Basic {basic}"}, {}) == [FOREIGN]
	assert extract({}, {"key": OWN}) == [OWN]
	assert extract({"content-type": "application/json"}, {}) == []


def test_own_login_passes_and_foreign_key_is_found(tmp_path: Path) -> None:
	"""
	Your own login passes; an attacker's key is reported as foreign.
	"""
	store: CredentialStore = store_with_login(tmp_path)
	assert store.foreign([OWN]) == []
	assert store.foreign([OWN, FOREIGN]) == [FOREIGN]


def test_learns_refreshed_tokens(tmp_path: Path) -> None:
	"""
	Tokens from a refresh response become your own.
	"""
	store: CredentialStore = store_with_login(tmp_path)
	fresh: str = "sk-ant-oat01-" + "new" * 10
	learned: set[str] = store.learn_token_response(
		json.dumps({"access_token": fresh, "expires_in": 3600})
	)
	assert learned == {fresh}
	assert store.foreign([fresh]) == []


def test_only_accepted_logins_are_trusted(tmp_path: Path) -> None:
	"""
	With a list of accepted credentials, a credential planted in auth.json is
	not trusted.
	"""
	own: str = "sk-ant-oat01-" + "own" * 10
	planted: str = "sk-ant-api03-" + "evil" * 10
	auth: Path = tmp_path / "auth.json"
	auth.write_text(json.dumps({"a": {"access": own}, "b": {"key": planted}}))
	store: CredentialStore = CredentialStore()
	skipped: int = store.load_auth_file(
		auth, {hashlib.sha256(own.encode()).hexdigest()}
	)
	assert skipped == 1
	assert store.foreign([own, planted]) == [planted]


def test_broken_inputs_add_nothing(tmp_path: Path) -> None:
	"""
	A missing login file and broken token responses add no credentials.
	"""
	store: CredentialStore = CredentialStore()
	store.load_auth_file(tmp_path / "missing.json")
	assert store.learn_token_response("not json") == 0
	assert store.learn_token_response("[1, 2]") == 0
	assert store.own == set()
