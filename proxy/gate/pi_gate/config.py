#!/usr/bin/env -S uv run

"""
Configuration of the gate, read from the environment the wrapper sets.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from pi_gate.detect.dlp import CATEGORIES


@dataclass(frozen=True)
class Provider:
	"""
	This class describes a model provider: its API hosts and its login hosts.
	"""

	name: str
	hosts: tuple[str, ...]
	auth_hosts: tuple[str, ...]


def parse_providers(text: str) -> dict[str, Provider]:
	"""
	This function parses providers.txt: a name and its hosts per line, login
	hosts marked with "auth:".
	"""
	providers: dict[str, Provider] = {}
	for line in text.splitlines():
		# Skip comments and empty lines
		fields: list[str] = line.split("#", 1)[0].split()
		if not fields:
			continue

		# Split the hosts into API and login hosts
		name, hosts = fields[0], fields[1:]
		api: tuple[str, ...] = tuple(
			h.lower() for h in hosts if not h.startswith("auth:")
		)
		auth: tuple[str, ...] = tuple(
			h.removeprefix("auth:").lower() for h in hosts if h.startswith("auth:")
		)
		providers[name] = Provider(name, api, auth)
	return providers


def parse_size(text: str) -> int:
	"""
	This function turns a size such as 512k, 2m or 4096 into bytes.
	"""
	# Split an optional unit from the number
	text = text.strip().lower()
	units: dict[str, int] = {"k": 1024, "m": 1024 * 1024}
	if text and text[-1] in units:
		return int(text[:-1]) * units[text[-1]]
	return int(text)


@dataclass(frozen=True)
class Config:
	"""
	This class holds everything the gate needs to decide on a request.
	"""

	level: int
	api_hosts: frozenset[str]
	auth_hosts: frozenset[str]
	extra_hosts: frozenset[str]
	categories: tuple[str, ...]
	auth_file: Path
	known_file: Path | None
	credential_envs: tuple[str, ...]
	log_path: Path | None
	allow_file: Path
	allow_file_hint: str
	forges_file: Path | None
	trust_hosts: frozenset[str]
	max_url: int
	max_headers: int
	web_budget: int
	guard_dir: Path | None
	guard_threshold: float

	@classmethod
	def from_env(cls, env: Mapping[str, str] = os.environ) -> "Config":
		"""
		This method builds the configuration from PI_GATE_* variables.
		"""
		# Load the selected providers
		file: Path = Path(
			env.get("PI_GATE_PROVIDERS_FILE", "/etc/pi-gate/providers.txt")
		)
		providers: dict[str, Provider] = parse_providers(file.read_text())
		api: set[str] = set()
		auth: set[str] = set()
		for name in env.get("PI_GATE_PROVIDERS", "anthropic").split():
			if name not in providers:
				raise ValueError(f"unknown provider: {name}")
			api |= set(providers[name].hosts)
			auth |= set(providers[name].auth_hosts)

		# Read the remaining settings
		categories: tuple[str, ...] = tuple(
			env.get("PI_GATE_DLP", " ".join(CATEGORIES)).split()
		)
		log: str = env.get("PI_GATE_LOG", "")
		known: str = env.get("PI_GATE_KNOWN", "")
		guard: str = env.get("PI_GATE_GUARD_DIR", "/opt/pi-gate/model")
		return cls(
			level=int(env.get("PI_GATE_LEVEL", "2")),
			api_hosts=frozenset(api),
			auth_hosts=frozenset(auth - api),
			extra_hosts=frozenset(
				h.lower() for h in env.get("PI_GATE_ALLOW", "").split()
			),
			categories=categories,
			auth_file=Path(env.get("PI_GATE_AUTH_FILE", "/etc/pi-gate/auth.json")),
			known_file=Path(known) if known else None,
			credential_envs=tuple(env.get("PI_GATE_CREDENTIAL_ENVS", "").split()),
			log_path=Path(log) if log else None,
			allow_file=Path(
				env.get("PI_GATE_ALLOW_FILE", "/etc/pi-gate/allow/allow.txt")
			),
			allow_file_hint=env.get("PI_GATE_ALLOW_FILE_HINT", ""),
			forges_file=Path(env["PI_GATE_FORGES_FILE"])
			if env.get("PI_GATE_FORGES_FILE")
			else None,
			trust_hosts=frozenset(
				h.lower() for h in env.get("PI_GATE_TRUST", "").split()
			),
			max_url=int(env.get("PI_GATE_MAX_URL", "1024")),
			max_headers=int(env.get("PI_GATE_MAX_HEADERS", "4096")),
			web_budget=parse_size(env.get("PI_GATE_WEB_BUDGET", "512k")),
			guard_dir=Path(guard) if guard and Path(guard).is_dir() else None,
			guard_threshold=float(env.get("PI_GATE_GUARD_THRESHOLD", "0.92")),
		)

	def kind(self, host: str) -> str | None:
		"""
		This method returns how a host is treated: "api" for provider hosts,
		"auth" for login hosts, "extra" for hosts allowed with --allow, or None.
		"""
		host = host.lower().rstrip(".")
		if host in self.api_hosts:
			return "api"
		if host in self.auth_hosts:
			return "auth"
		if host in self.extra_hosts:
			return "extra"
		return None
