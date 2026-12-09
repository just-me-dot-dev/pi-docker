#!/usr/bin/env -S uv run

"""
The code forges the user lets the agent work with: GitHub and Gitea hosts,
the repositories on them and the token the gate adds. The file lives on the
host and is mounted into the proxy only; the agent never sees a token.
"""

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# The kinds of forges and the hosts each one talks to
FLAVORS: frozenset[str] = frozenset({"github", "gitea"})
GITHUB_HOSTS: frozenset[str] = frozenset({"github.com", "api.github.com"})

# Branches nobody pushes to from the sandbox unless the file says otherwise
DEFAULT_PROTECTED: tuple[str, ...] = ("main", "master")

HOST_NAME: re.Pattern[str] = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
REPO_NAME: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_.-]+/(?:[A-Za-z0-9_.-]+|\*)$")
BRANCH_NAME: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_./-]+$")
FORGE_KEYS: frozenset[str] = frozenset(
	{
		"flavor",
		"host",
		"port",
		"token",
		"repos",
		"protected",
		"allow_http",
		"allow_merge",
		"allow_delete",
	}
)


@dataclass(frozen=True)
class Forge:
	"""
	This class is one forge: where it is, how its API looks, which
	repositories the agent may use and the token for them.
	"""

	flavor: str
	host: str
	token: str = field(repr=False)
	repos: frozenset[str]
	protected: frozenset[str]
	allow_http: bool
	port: int
	allow_merge: bool
	allow_delete: bool

	def hosts(self) -> frozenset[str]:
		"""
		This method returns every host name the forge answers on.
		"""
		return GITHUB_HOSTS if self.flavor == "github" else frozenset({self.host})

	def allows_repo(self, repo: str) -> bool:
		"""
		This method tells whether the agent may use a lower-case OWNER/NAME:
		it is listed, or its owner is listed as OWNER/*.
		"""
		return repo in self.repos or f"{repo.split('/')[0]}/*" in self.repos

	def is_api(self, host: str) -> bool:
		"""
		This method tells whether a request to a host is an API request. On
		GitHub the API has its own host; on Gitea it shares the host with git.
		"""
		return host == "api.github.com" if self.flavor == "github" else False


def parse_forge(table: dict[str, object]) -> Forge:
	"""
	This function checks one [[forge]] table and returns the forge. It raises
	ValueError with a message for the user when something is wrong.
	"""
	# Reject keys nobody knows, since a typo could weaken a rule
	unknown: set[str] = set(table) - FORGE_KEYS
	if unknown:
		raise ValueError(f"unknown key: {', '.join(sorted(unknown))}")

	# Read the basics
	flavor: object = table.get("flavor")
	host: object = table.get("host")
	token: object = table.get("token")
	if flavor not in FLAVORS:
		raise ValueError('flavor must be "github" or "gitea"')
	if not isinstance(host, str) or not HOST_NAME.match(host.lower()):
		raise ValueError("host must be a host name")
	if flavor == "github" and host.lower() != "github.com":
		raise ValueError('a github forge has the host "github.com"')
	if not isinstance(token, str) or not token.strip() or token != token.strip():
		raise ValueError("token must be a non-empty string without spaces")

	# Read the repositories and the protected branches
	repos: object = table.get("repos")
	if not isinstance(repos, list) or not repos:
		raise ValueError("repos must be a list of OWNER/NAME")
	if not all(isinstance(r, str) and REPO_NAME.match(r) for r in repos):
		raise ValueError("every repo must look like OWNER/NAME or OWNER/*")
	protected: object = table.get("protected", list(DEFAULT_PROTECTED))
	if not isinstance(protected, list) or not all(
		isinstance(b, str) and BRANCH_NAME.match(b) for b in protected
	):
		raise ValueError("protected must be a list of branch names")
	allow_http: object = table.get("allow_http", False)
	if not isinstance(allow_http, bool):
		raise ValueError("allow_http must be true or false")
	allow_merge: object = table.get("allow_merge", False)
	if not isinstance(allow_merge, bool):
		raise ValueError("allow_merge must be true or false")
	allow_delete: object = table.get("allow_delete", False)
	if not isinstance(allow_delete, bool):
		raise ValueError("allow_delete must be true or false")
	port: object = table.get("port", 80 if allow_http else 443)
	if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
		raise ValueError("port must be a number from 1 to 65535")
	if flavor == "github" and port != 443:
		raise ValueError("a github forge uses port 443")
	return Forge(
		flavor=str(flavor),
		host=host.lower(),
		token=token,
		repos=frozenset(r.lower() for r in repos),
		protected=frozenset(protected),
		allow_http=allow_http,
		port=port,
		allow_merge=allow_merge,
		allow_delete=allow_delete,
	)


class Forges:
	"""
	This class holds the configured forges and finds the one for a host.
	"""

	def __init__(self, forges: list[Forge]) -> None:
		"""
		Initialize Forges. A host may belong to one forge only.
		"""
		self.forges: list[Forge] = forges
		self.by_host: dict[str, Forge] = {}
		for forge in forges:
			for host in forge.hosts():
				if host in self.by_host:
					raise ValueError(f"{host} is configured twice")
				self.by_host[host] = forge

	def find(self, host: str) -> Forge | None:
		"""
		This method returns the forge that answers on a host, or None.
		"""
		return self.by_host.get(host.lower().rstrip("."))

	def port_allowed(self, host: str, port: int) -> bool:
		"""
		This method tells whether a forge listens on a port of a host, which
		the gate then lets through although it is not HTTP or HTTPS.
		"""
		forge: Forge | None = self.find(host)
		return forge is not None and forge.port == port

	def hosts(self) -> frozenset[str]:
		"""
		This method returns every host of every forge.
		"""
		return frozenset(self.by_host)


def parse_forges(text: str) -> Forges:
	"""
	This function parses the forges file. It raises ValueError with a message
	for the user when the file is wrong.
	"""
	try:
		data: dict[str, object] = tomllib.loads(text)
	except tomllib.TOMLDecodeError as error:
		raise ValueError(f"not valid TOML: {error}") from error
	tables: object = data.get("forge", [])
	if set(data) - {"forge"} or not isinstance(tables, list):
		raise ValueError("the file holds [[forge]] tables only")
	forges: list[Forge] = []
	for number, table in enumerate(tables, start=1):
		try:
			forges.append(parse_forge(table))
		except ValueError as error:
			raise ValueError(f"[[forge]] number {number}: {error}") from error
	return Forges(forges)


def load_forges(path: Path | None) -> Forges:
	"""
	This function reads the forges file. No path or no file means no forges.
	"""
	if path is None or not path.is_file():
		return Forges([])
	return parse_forges(path.read_text())
