#!/usr/bin/env -S uv run

"""
Provider pinning: know your own credentials and spot foreign ones in a
request, such as an attacker's API key planted by a prompt injection.
"""

import base64
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

# Shorter strings are not treated as credentials (ids, expiry times, names)
MIN_LENGTH: int = 16

# Headers and query parameters that carry an API key or token
_KEY_HEADERS: tuple[str, ...] = ("x-api-key", "api-key", "x-goog-api-key")
_KEY_PARAMS: tuple[str, ...] = ("key", "api_key", "api-key")

# Token response fields that hold credentials
_TOKEN_FIELDS: tuple[str, ...] = (
	"access_token",
	"refresh_token",
	"id_token",
	"token",
	"key",
)


def collect_strings(value: object) -> set[str]:
	"""
	This function returns every string in a JSON value that is long enough
	to be a credential.
	"""
	# Walk dictionaries and lists, keep long strings
	found: set[str] = set()
	if isinstance(value, str):
		if len(value) >= MIN_LENGTH:
			found.add(value)
	elif isinstance(value, Mapping):
		for item in value.values():
			found |= collect_strings(item)
	elif isinstance(value, list):
		for item in value:
			found |= collect_strings(item)
	return found


def _from_authorization(header: str) -> list[str]:
	"""
	This function returns the credentials in an Authorization header.
	"""
	# Split the scheme from the value
	scheme, _, value = header.strip().partition(" ")
	value = value.strip()
	if not value:
		return [scheme] if len(scheme) >= MIN_LENGTH else []

	# Basic carries user:password; the password is the secret
	if scheme.lower() == "basic":
		try:
			decoded: str = base64.b64decode(value).decode()
		except ValueError:
			return [value]
		return [decoded.partition(":")[2] or decoded]
	return [value]


def extract(headers: Mapping[str, str], query: Mapping[str, str]) -> list[str]:
	"""
	This function returns every credential a request carries in its headers
	or query parameters. Header names must be lower case.
	"""
	# Read the Authorization header and the API key headers
	found: list[str] = []
	if "authorization" in headers:
		found += _from_authorization(headers["authorization"])
	for name in _KEY_HEADERS:
		if headers.get(name):
			found.append(headers[name].strip())

	# Read API keys passed in the URL
	for name in _KEY_PARAMS:
		if query.get(name):
			found.append(query[name].strip())
	return found


class CredentialStore:
	"""
	This class holds the credentials that belong to you. It learns them once
	from pi's login file at the start, from variables you passed, and from
	token responses of the login hosts during the session. It never reloads
	the login file, because the agent can write to it.
	"""

	def __init__(self) -> None:
		"""
		Initialize an empty CredentialStore.
		"""
		self.own: set[str] = set()

	def add(self, values: Iterable[str]) -> None:
		"""
		This method adds credentials that are long enough.
		"""
		self.own |= {v for v in values if len(v) >= MIN_LENGTH}

	def load_auth_file(self, path: Path) -> None:
		"""
		This method adds every credential in pi's auth.json. A missing or
		broken file adds nothing.
		"""
		try:
			data: object = json.loads(path.read_text())
		except (OSError, ValueError):
			return
		self.add(collect_strings(data))

	def learn_token_response(self, body: str) -> int:
		"""
		This method adds the tokens of a login or refresh response and returns
		how many were new.
		"""
		# Parse the JSON body and keep the token fields
		try:
			data: object = json.loads(body)
		except ValueError:
			return 0
		if not isinstance(data, Mapping):
			return 0
		tokens: set[str] = set()
		for field in _TOKEN_FIELDS:
			if isinstance(data.get(field), str):
				tokens.add(data[field])
		before: int = len(self.own)
		self.add(tokens)
		return len(self.own) - before

	def foreign(self, credentials: Iterable[str]) -> list[str]:
		"""
		This method returns the credentials that are not yours.
		"""
		return [c for c in credentials if c not in self.own]
