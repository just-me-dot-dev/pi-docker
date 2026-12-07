#!/usr/bin/env -S uv run

"""
Configuration of the gate, read from the environment the wrapper sets.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from pi_gate.dlp import CATEGORIES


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
	credential_envs: tuple[str, ...]
	log_path: Path | None
	run_dir: Path
	rule_files: tuple[Path, ...]
	project: str
	project_rules: str
	approval_timeout: float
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
		known: dict[str, Provider] = parse_providers(file.read_text())
		api: set[str] = set()
		auth: set[str] = set()
		for name in env.get("PI_GATE_PROVIDERS", "anthropic").split():
			if name not in known:
				raise ValueError(f"unknown provider: {name}")
			api |= set(known[name].hosts)
			auth |= set(known[name].auth_hosts)

		# Read the remaining settings
		categories: tuple[str, ...] = tuple(
			env.get("PI_GATE_DLP", " ".join(CATEGORIES)).split()
		)
		log: str = env.get("PI_GATE_LOG", "")
		rules: Path = Path(env.get("PI_GATE_RULES_DIR", "/etc/pi-gate/rules"))
		project_rules: str = env.get("PI_GATE_PROJECT_RULES", "")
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
			credential_envs=tuple(env.get("PI_GATE_CREDENTIAL_ENVS", "").split()),
			log_path=Path(log) if log else None,
			run_dir=Path(env.get("PI_GATE_RUN_DIR", "/run/pi-gate")),
			rule_files=(rules / "allow.txt",)
			+ ((rules / project_rules,) if project_rules else ()),
			project=env.get("PI_GATE_PROJECT", ""),
			project_rules=project_rules,
			approval_timeout=float(env.get("PI_GATE_APPROVAL_TIMEOUT", "60")),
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
