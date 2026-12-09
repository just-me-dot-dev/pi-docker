#!/usr/bin/env -S uv run

"""
Host kinds: how the gate treats a host. Provider hosts ("api") take only your
own credentials, login hosts ("auth") only refreshes of your token, allowed
hosts ("extra") take data, and everything else ("web") can only be read.
"""

from pi_gate.allowlist import AllowList
from pi_gate.config import Config


class Hosts:
	"""
	This class sorts hosts into kinds, from the configuration and from the
	allow file, which it reads again when it changes.
	"""

	def __init__(self, config: Config) -> None:
		"""
		Initialize Hosts from the configuration.
		"""
		self.config: Config = config
		self.allowed: AllowList = AllowList(config.allow_file)

	def kind(self, host: str) -> str:
		"""
		This method returns how a host is treated: "api", "auth", "extra" for
		hosts the user allowed with an option or in the allow file, or "web".
		"""
		known: str | None = self.config.kind(host)
		if known is not None:
			return known
		if host.lower().rstrip(".") in self.allowed.hosts():
			return "extra"
		return "web"

	def named(self) -> frozenset[str]:
		"""
		This method returns every host that is not plain web.
		"""
		return (
			self.config.api_hosts
			| self.config.auth_hosts
			| self.config.extra_hosts
			| self.allowed.hosts()
		)
