#!/usr/bin/env -S uv run

"""
The accepted credentials: hashes of the logins you accepted, kept outside the
agent's reach. The gate trusts only these, and the state review adds to them.
"""

import hashlib
from pathlib import Path


def credential_hash(value: str) -> str:
	"""
	This function returns the hash under which a credential is remembered.
	The store never holds the credential itself.
	"""
	return hashlib.sha256(value.encode()).hexdigest()


def read_known(path: Path) -> set[str]:
	"""
	This function returns the hashes of the credentials you accepted. A
	missing file holds none.
	"""
	try:
		return {line.strip() for line in path.read_text().splitlines() if line.strip()}
	except OSError:
		return set()


def add_known(path: Path, values: set[str]) -> None:
	"""
	This function adds credentials to a list of hashes, such as the accepted
	ones.
	"""
	known: set[str] = read_known(path) | {credential_hash(v) for v in values}
	path.write_text("".join(f"{h}\n" for h in sorted(known)))
