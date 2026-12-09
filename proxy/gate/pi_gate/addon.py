#!/usr/bin/env -S uv run

"""
The mitmproxy addon of pi-docker levels 2 and 3. Every request leaves the
container only through it. This module holds the hooks and decides which
check applies; the checks live in pi_gate.checks. Every hook fails closed:
when the gate cannot judge a request, the request does not leave.
"""

import os

from mitmproxy import http, tcp, udp
from mitmproxy.proxy import server_hooks

from pi_gate.checks.block import BLOCKED, block
from pi_gate.checks.credentials import CredentialCheck
from pi_gate.checks.destination import DestinationCheck
from pi_gate.checks.forge import BLOCKED as FORGE_BLOCKED
from pi_gate.checks.forge import OTHER as FORGE_OTHER
from pi_gate.checks.forge import ForgeCheck
from pi_gate.checks.injection import KIND, InjectionCheck
from pi_gate.checks.masking import RequestMasker, summary
from pi_gate.checks.web import ReadOnlyWeb
from pi_gate.config import Config
from pi_gate.detect.credentials import CredentialStore
from pi_gate.detect.dlp import Finding, Masker
from pi_gate.detect.guard import Guard
from pi_gate.eventlog import EventLog
from pi_gate.forges import Forges, load_forges
from pi_gate.hosts import Hosts
from pi_gate.known import read_known

# Ports pi may reach: HTTPS and plain HTTP
ALLOWED_PORTS: frozenset[int] = frozenset({443, 80})


def own_credentials(config: Config) -> tuple[CredentialStore, int]:
	"""
	This function learns your own credentials from pi's login, as far as you
	accepted it, and from passed variables. It returns them and the number of
	logins it did not trust.
	"""
	credentials: CredentialStore = CredentialStore()
	known: set[str] | None = None
	if config.known_file is not None:
		known = read_known(config.known_file)
	untrusted: int = credentials.load_auth_file(config.auth_file, known)
	credentials.add(os.environ.get(name, "") for name in config.credential_envs)
	return credentials, untrusted


class Gate:
	"""
	This class decides on every connection and request of the agent: it
	pins provider hosts to your own credentials, masks secrets and personal
	data, lets the agent read the public web but not send data to it, and, at
	level 3, lets pi-guard read web content before the agent does.
	"""

	def __init__(self, config: Config) -> None:
		"""
		Initialize Gate and learn your credentials once.
		"""
		# Save the configuration and set up the shared parts
		self.config: Config = config
		self.log: EventLog = EventLog(config.log_path)
		self.forges: Forges = load_forges(config.forges_file)
		self.hosts: Hosts = Hosts(config, self.forges)
		self.masker: Masker = Masker(config.categories)
		self.credentials: CredentialStore
		self.credentials, untrusted = own_credentials(config)

		# Set up the checks
		guard: Guard | None = None
		if config.level >= 3 and config.guard_dir is not None:
			guard = Guard(config.guard_dir)
		self.forge: ForgeCheck = ForgeCheck(self.forges, self.log)
		self.web: ReadOnlyWeb = ReadOnlyWeb(config, self.log)
		self.pinning: CredentialCheck = CredentialCheck(
			self.credentials, config.known_file, self.masker, self.web, self.log
		)
		self.masking: RequestMasker = RequestMasker(self.masker, self.credentials)
		self.destination: DestinationCheck = DestinationCheck(self.hosts, self.log)
		self.injection: InjectionCheck = InjectionCheck(guard, config, self.log)

		# Record the start
		self.log.write(
			"start",
			level=config.level,
			hosts=" ".join(sorted(self.hosts.named())),
			dlp=" ".join(config.categories),
			credentials=len(self.credentials.own),
			untrusted=untrusted,
			guard="on" if guard else "off",
			forges=" ".join(sorted(self.forges.hosts())),
		)

	def port_allowed(self, host: str, port: int) -> bool:
		"""
		This method tells whether a port may be reached: HTTP, HTTPS, or the
		port a forge listens on.
		"""
		return port in ALLOWED_PORTS or self.forges.port_allowed(host, port)

	def fail(self, flow: http.HTTPFlow, error: Exception) -> None:
		"""
		This method blocks a flow the gate could not judge, and logs why.
		"""
		self.log.write(
			"blocked",
			host=flow.request.host,
			reason="error",
			error=type(error).__name__,
		)
		block(flow, "pi-docker could not check this request.")

	def http_connect(self, flow: http.HTTPFlow) -> None:
		"""
		This hook refuses tunnels to other ports than HTTP and HTTPS, before
		any connection or DNS lookup leaves the proxy. Hosts are judged per
		request, because only then the method is known.
		"""
		try:
			if not self.port_allowed(flow.request.host, flow.request.port):
				self.log.write(
					"blocked",
					host=flow.request.host,
					port=flow.request.port,
					reason="port",
				)
				block(flow, f"port {flow.request.port} is not allowed")
		except Exception as error:
			self.fail(flow, error)

	async def request(self, flow: http.HTTPFlow) -> None:
		"""
		This hook checks host, method, credentials and content of every
		request. A request that raises an error is blocked.
		"""
		try:
			self.check_request(flow)
		except Exception as error:
			self.fail(flow, error)

	def check_request(self, flow: http.HTTPFlow) -> None:
		"""
		This method checks one request and blocks it when it may not leave.
		"""
		# Check the port again, also for plain HTTP without a tunnel
		request: http.Request = flow.request
		host: str = request.host
		if not self.port_allowed(host, request.port):
			self.log.write("blocked", host=host, reason="port")
			block(flow, f"port {request.port} is not allowed")
			return
		kind: str = self.hosts.kind(host)
		flow.metadata[KIND] = kind

		# Refuse a Host header that names another host (domain fronting)
		named: str = request.host_header or host
		if named.split(":")[0].lower().rstrip(".") != host.lower().rstrip("."):
			self.log.write("blocked", host=host, named=named, reason="host header")
			block(flow, f"the Host header {named} does not match {host}")
			return

		# A body the gate cannot decode cannot be checked
		try:
			request.get_content(strict=True)
		except ValueError:
			self.log.write("blocked", host=host, reason="undecodable body")
			block(flow, "the body cannot be decoded, so pi-docker cannot check it.")
			return

		# Login hosts take only refreshes of your own token
		if kind == "auth":
			if self.pinning.allows_login(flow):
				self.log.write("allowed", host=host, method=request.method, kind=kind)
			return

		# Provider hosts only take your own credentials, and no cookies
		if kind == "api":
			if not self.pinning.allows_provider(flow):
				return
			if "cookie" in request.headers:
				del request.headers["cookie"]

		# Forge hosts take what the forges file allows; requests about other
		# repositories are judged like any other host
		if kind == "forge":
			outcome: str = self.forge.check(flow)
			if outcome == FORGE_BLOCKED:
				return
			if outcome == FORGE_OTHER:
				kind = self.hosts.plain_kind(host)
				flow.metadata[KIND] = kind

		# Other web hosts are read-only
		if kind == "web" and not self.web.allows(flow):
			return

		# Mask sensitive data in the URL, the headers and the body. A git
		# pack is binary and left alone.
		is_pack: bool = kind == "forge" and request.path.split("?", 1)[0].endswith(
			("/git-receive-pack", "/git-upload-pack")
		)
		findings: list[Finding] = self.masking.mask_request(request, not is_pack)
		self.log.write(
			"masked" if findings else "allowed",
			host=host,
			method=request.method,
			path=request.path[:80],
			kind=kind,
			**summary(findings),
		)

	async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
		"""
		This hook refuses connections from web requests to addresses that are
		not on the public internet: your network, the host, the cloud metadata
		service. It connects to the address it checked, so a second DNS answer
		cannot point elsewhere.
		"""
		try:
			await self.destination.check(data)
		except Exception as error:
			data.server.error = f"pi-docker could not check the destination: {error}"
			self.log.write("blocked", reason="destination", error=type(error).__name__)

	def responseheaders(self, flow: http.HTTPFlow) -> None:
		"""
		This hook streams server-sent events, so model output arrives at once.
		Responses pi-guard must read are never streamed.
		"""
		try:
			kind: str = (
				flow.response.headers.get("content-type", "") if flow.response else ""
			)
			if kind.startswith("text/event-stream") and not self.injection.must_scan(
				flow
			):
				flow.response.stream = True
		except Exception as error:
			self.fail(flow, error)

	async def response(self, flow: http.HTTPFlow) -> None:
		"""
		This hook learns new tokens from refresh responses and, at level 3,
		lets pi-guard read web content before it reaches the agent. A response
		that raises an error is blocked.
		"""
		try:
			if flow.response is None or flow.response.stream:
				return
			if flow.metadata.get(BLOCKED):
				return
			self.pinning.learn(flow)
			if self.injection.must_scan(flow):
				await self.injection.check(flow)
		except Exception as error:
			self.fail(flow, error)

	def websocket_message(self, flow: http.HTTPFlow) -> None:
		"""
		This hook masks text messages the agent sends over a WebSocket to an
		allowed host. A message that raises an error is dropped.
		"""
		message = flow.websocket.messages[-1] if flow.websocket else None
		if message is None or not message.from_client:
			return
		try:
			if not message.is_text:
				return
			findings: list[Finding] = self.masking.mask_message(message)
			if findings:
				self.log.write(
					"masked",
					host=flow.request.host,
					channel="websocket",
					**summary(findings),
				)
		except Exception as error:
			message.drop()
			self.log.write("blocked", channel="websocket", error=type(error).__name__)

	def tcp_start(self, flow: tcp.TCPFlow) -> None:
		"""
		This hook kills raw TCP inside a tunnel; only HTTP may pass.
		"""
		self.log.write("blocked", reason="raw tcp")
		flow.kill()

	def udp_start(self, flow: udp.UDPFlow) -> None:
		"""
		This hook kills UDP; only HTTP may pass.
		"""
		self.log.write("blocked", reason="udp")
		flow.kill()
