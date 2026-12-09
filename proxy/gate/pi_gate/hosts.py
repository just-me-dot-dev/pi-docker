#!/usr/bin/env -S uv run

"""
Host kinds: how the gate treats a host. Provider hosts ("api") take only your
own credentials, login hosts ("auth") only refreshes of your token, allowed
hosts ("extra") take data, forge hosts ("forge") take what the forges file
allows, and everything else ("web") can only be read.
"""

from pi_gate.allowlist import AllowList
from pi_gate.config import Config
from pi_gate.forges import Forges


class Hosts:
	"""
	This class sorts hosts into kinds, from the configuration and from the
	allow file, which it reads again when it changes.
	"""

	def __init__(self, config: Config, forges: Forges) -> None:
		"""
		Initialize Hosts from the configuration and the forges.
		"""
		self.config: Config = config
		self.forges: Forges = forges
		self.allowed: AllowList = AllowList(config.allow_file)

	def kind(self, host: str) -> str:
		"""
		This method returns how a host is treated: "api", "auth", "forge" for
		the hosts of a forge, "extra" for hosts the user allowed with an option
		or in the allow file, or "web".
		"""
		known: str | None = self.config.kind(host)
		if known is not None:
			return known
		if self.forges.find(host) is not None:
			return "forge"
		return self.plain_kind(host)

	def plain_kind(self, host: str) -> str:
		"""
		This method returns how a host is treated when it is no forge, or
		when a request is not about one of the forge's repositories: "extra"
		or "web".
		"""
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
			| self.forges.hosts()
		)
