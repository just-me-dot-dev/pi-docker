#!/usr/bin/env -S uv run

"""
The destination check: the read-only web is the public internet. Web hosts on
your network, on the host and in the cloud metadata range are refused.
"""

from mitmproxy.proxy import server_hooks

from pi_gate.detect.addresses import is_public, resolve
from pi_gate.eventlog import EventLog
from pi_gate.hosts import Hosts


class DestinationCheck:
	"""
	This class resolves the destination of a connection once, refuses it when
	it is not public, and pins the connection to the address it checked.
	"""

	def __init__(self, hosts: Hosts, log: EventLog) -> None:
		"""
		Initialize DestinationCheck.
		"""
		self.hosts: Hosts = hosts
		self.log: EventLog = log

	async def check(self, data: server_hooks.ServerConnectionHookData) -> None:
		"""
		This method resolves the destination of a connection and refuses it
		when any of its addresses is not public. Hosts you allowed may be
		private.
		"""
		# Only web hosts are limited to the public internet
		if data.server.address is None:
			return
		host: str = str(data.server.address[0])
		port: int = int(data.server.address[1])
		if self.hosts.kind(host) != "web":
			return

		# Resolve once and check every address
		addresses: list[str] = await resolve(host, port)
		private: list[str] = [a for a in addresses if not is_public(a)]
		if not addresses or private:
			self.log.write("blocked", host=host, reason="private address")
			data.server.error = (
				f"pi-docker blocked {host}: it is not on the public internet. "
				"To let pi reach a host on your network, allow it."
			)
			return

		# Connect to the checked address; TLS still names the host
		if data.server.sni is None and addresses[0] != host:
			data.server.sni = host
		data.server.address = (addresses[0], port)
