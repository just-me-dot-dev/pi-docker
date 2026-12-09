#!/usr/bin/env -S uv run

"""
Data loss prevention: find secrets and personal data in outgoing text and
replace them with stable placeholders.
"""

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass

# Placeholders look like MASKED-openai-key-1a2b3c4d. They are safe inside JSON
# strings and URLs, and the same secret always gets the same placeholder, so
# prompt caches stay valid.
PLACEHOLDER_PREFIX: str = "MASKED-"

# A match must not continue a longer token, such as base64 data of an image.
# JSON escapes (\n, \r, \t) right before a match still count as a boundary,
# and a match never starts on the letter of an escape (the t of \t, the u of
# \u00e9): cutting that letter out would leave an invalid JSON escape behind.
_ESCAPE_END: str = r"(?<=\\[nrt])"
_NOT_ESCAPE_LETTER: str = r"(?<!(?<!\\)\\)"
_START: str = rf"(?:{_ESCAPE_END}|(?<![A-Za-z0-9+/_\-]){_NOT_ESCAPE_LETTER})"
_END: str = r"(?![A-Za-z0-9+/_\-])"

# An scp-style git or ssh target (git@host:org/repo) or an ssh:// URL names a
# server, not a person, and the agent needs it to run git and ssh.
_SERVER_TARGET: str = (
	r"(?<!ssh://)"
	r"(?![\w.%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*:[\w.~\-]+/)"
)


def _luhn(digits: str) -> bool:
	"""
	This function checks the Luhn checksum of a card number.
	"""
	# Double every second digit from the right
	total: int = 0
	for index, char in enumerate(reversed(digits)):
		value: int = int(char)
		if index % 2 == 1:
			value *= 2
			if value > 9:
				value -= 9
		total += value
	return total % 10 == 0


def valid_card(match: str) -> bool:
	"""
	This function accepts card numbers with a known prefix, a card length and
	a valid Luhn checksum.
	"""
	# Keep only the digits and check length and issuer prefix
	digits: str = re.sub(r"\D", "", match)
	if not 13 <= len(digits) <= 19:
		return False
	if not re.match(r"4|5[1-5]|2[2-7]|3[47]|6(?:011|5)", digits):
		return False
	return _luhn(digits)


def valid_iban(match: str) -> bool:
	"""
	This function accepts IBANs whose mod-97 checksum is 1.
	"""
	# Move the country and check digits to the end, then turn letters into
	# numbers (A = 10 ... Z = 35)
	iban: str = match.replace(" ", "").upper()
	if not 15 <= len(iban) <= 34:
		return False
	moved: str = iban[4:] + iban[:4]
	number: str = "".join(str(int(char, 36)) for char in moved)
	return int(number) % 97 == 1


def valid_ipv4(match: str) -> bool:
	"""
	This function accepts IPv4 addresses with octets up to 255. Loopback and
	the unspecified address carry no information and are ignored.
	"""
	# Check the octets and skip addresses without information
	octets: list[str] = match.split(".")
	if any(int(octet) > 255 for octet in octets):
		return False
	return match not in ("127.0.0.1", "0.0.0.0")


def valid_phone(match: str) -> bool:
	"""
	This function accepts international numbers with 8 to 15 digits.
	"""
	# Count the digits
	digits: int = sum(char.isdigit() for char in match)
	return 8 <= digits <= 15


@dataclass(frozen=True)
class Rule:
	"""
	This class describes one kind of data to mask: its name, its category,
	the pattern and an optional check that removes false matches.
	"""

	kind: str
	category: str
	pattern: re.Pattern[str]
	check: Callable[[str], bool] | None = None


def _rule(
	kind: str,
	category: str,
	pattern: str,
	check: Callable[[str], bool] | None = None,
	flags: int = 0,
) -> Rule:
	"""
	This function builds a rule from a pattern without boundaries.
	"""
	return Rule(kind, category, re.compile(_START + pattern + _END, flags), check)


# Rules in the order they are applied. Specific patterns come first, so a
# key is named after its provider and not as a generic token.
RULES: tuple[Rule, ...] = (
	Rule(
		"private-key",
		"keys",
		re.compile(
			r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----.{0,20000}?"
			r"-----END [A-Z ]{0,30}PRIVATE KEY-----",
			re.DOTALL,
		),
	),
	_rule("anthropic-key", "keys", r"sk-ant-(?:api03|oat01|ort01|admin01)-[\w\-]{20,}"),
	_rule("openrouter-key", "keys", r"sk-or-v1-[0-9a-f]{64}"),
	_rule(
		"openai-key",
		"keys",
		r"sk-(?:(?:proj|svcacct|admin)-[\w\-]{20,}"
		r"|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})",
	),
	_rule(
		"github-token",
		"keys",
		r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_\w{22,255})",
	),
	_rule("aws-access-key", "keys", r"(?:AKIA|ASIA)[A-Z0-9]{16}"),
	_rule("google-api-key", "keys", r"AIza[\w\-]{35}"),
	_rule("slack-token", "keys", r"xox[abprs]-[A-Za-z0-9\-]{10,}"),
	_rule("stripe-key", "keys", r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}"),
	_rule("jwt", "keys", r"eyJ[\w\-]{8,}\.eyJ[\w\-]{8,}\.[\w\-]{8,}"),
	_rule("iban", "pii", r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}", valid_iban),
	_rule("card", "pii", r"\d(?:[ \-]?\d){12,18}", valid_card),
	_rule(
		"email",
		"pii",
		_SERVER_TARGET
		+ r"[\w.%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}",
	),
	_rule(
		"phone", "pii", r"\+\d{1,3}(?:[ \-]?\(?\d{1,4}\)?){2,5}(?!\.\d)", valid_phone
	),
	Rule(
		"ipv4",
		"network",
		re.compile(
			rf"(?:{_ESCAPE_END}|(?<![\w.]))(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?![\w]|\.\d)"
		),
		valid_ipv4,
	),
)

# Every category, for configuration and help texts
CATEGORIES: tuple[str, ...] = ("keys", "pii", "network")


@dataclass(frozen=True)
class Finding:
	"""
	This class describes one masked value: its kind and the placeholder that
	replaced it. The value itself is never stored.
	"""

	kind: str
	placeholder: str


def placeholder(kind: str, value: str) -> str:
	"""
	This function returns the stable placeholder for a value.
	"""
	digest: str = hashlib.sha256(value.encode()).hexdigest()[:8]
	return f"{PLACEHOLDER_PREFIX}{kind}-{digest}"


class Masker:
	"""
	This class masks the enabled categories of sensitive data in text.
	"""

	def __init__(self, categories: tuple[str, ...] = CATEGORIES) -> None:
		"""
		Initialize Masker with the categories to mask.
		"""
		# Keep only the rules of the enabled categories
		unknown: set[str] = set(categories) - set(CATEGORIES)
		if unknown:
			raise ValueError(f"unknown categories: {', '.join(sorted(unknown))}")
		self.rules: tuple[Rule, ...] = tuple(
			r for r in RULES if r.category in categories
		)

	def mask(
		self, text: str, keep: frozenset[str] = frozenset()
	) -> tuple[str, list[Finding]]:
		"""
		This method returns the masked text and the list of findings. Values in
		keep stay as they are.
		"""
		findings: list[Finding] = []

		def replace(rule: Rule, match: re.Match[str]) -> str:
			"""
			This function replaces one match. When the check rejects it, shorter
			candidates without trailing groups are tried, because a greedy
			pattern can swallow the number next to an IBAN or a card.
			"""
			value: str = match.group(0)
			candidate: str = value
			while rule.check is not None and not rule.check(candidate):
				if " " not in candidate.strip():
					return value
				candidate = candidate.rstrip().rsplit(" ", 1)[0]
			if candidate in keep:
				return value
			marker: str = placeholder(rule.kind, candidate)
			findings.append(Finding(rule.kind, marker))
			return marker + value[len(candidate) :]

		# Apply every rule in order
		for rule in self.rules:
			text = rule.pattern.sub(lambda m, r=rule: replace(r, m), text)
		return text, findings
