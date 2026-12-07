#!/usr/bin/env -S uv run

"""
The mitmproxy addon of pi-docker level 2. Every request leaves the
container only through it.
"""

import os

from mitmproxy import http, tcp, udp

from pi_gate.config import Config
from pi_gate.credentials import CredentialStore, extract
from pi_gate.dlp import Finding, Masker
from pi_gate.eventlog import EventLog

# Ports pi may reach: HTTPS and plain HTTP
ALLOWED_PORTS: frozenset[int] = frozenset({443, 80})

# Headers that carry credentials. They are pinned on provider hosts and never
# masked, because they must reach the host they belong to.
CREDENTIAL_HEADERS: frozenset[str] = frozenset(
	{"authorization", "x-api-key", "api-key", "x-goog-api-key", "proxy-authorization"}
)


def block(flow: http.HTTPFlow, reason: str) -> None:
	"""
	This function answers a request with 403 and the reason, so pi and the
	user can see why it failed.
	"""
	text: str = f"pi-docker blocked this request: {reason}\n"
	flow.response = http.Response.make(
		403, text.encode(), {"content-type": "text/plain"}
	)


def summary(findings: list[Finding]) -> dict[str, int]:
	"""
	This function counts the findings per kind.
	"""
	counts: dict[str, int] = {}
	for finding in findings:
		counts[finding.kind] = counts.get(finding.kind, 0) + 1
	return counts


class Gate:
	"""
	This class decides on every connection and request of the agent: it
	allows only known hosts, pins provider hosts to your own credentials and
	masks secrets and personal data in everything else that goes out.
	"""

	def __init__(self, config: Config) -> None:
		"""
		Initialize Gate and learn your credentials once.
		"""
		# Save the configuration and set up the parts
		self.config: Config = config
		self.masker: Masker = Masker(config.categories)
		self.log: EventLog = EventLog(config.log_path)

		# Learn your own credentials from pi's login and passed variables
		self.credentials: CredentialStore = CredentialStore()
		self.credentials.load_auth_file(config.auth_file)
		self.credentials.add(
			os.environ.get(name, "") for name in config.credential_envs
		)
		self.log.write(
			"start",
			level=config.level,
			hosts=" ".join(
				sorted(config.api_hosts | config.auth_hosts | config.extra_hosts)
			),
			dlp=" ".join(config.categories),
			credentials=len(self.credentials.own),
		)

	def http_connect(self, flow: http.HTTPFlow) -> None:
		"""
		This hook refuses tunnels to unknown hosts and ports, before any
		connection or DNS lookup leaves the proxy.
		"""
		host: str = flow.request.host
		if flow.request.port not in ALLOWED_PORTS:
			self.log.write("blocked", host=host, port=flow.request.port, reason="port")
			block(flow, f"port {flow.request.port} is not allowed")
		elif self.config.kind(host) is None:
			self.log.write("blocked", host=host, reason="host not allowed")
			block(flow, f"{host} is not allowed")

	def request(self, flow: http.HTTPFlow) -> None:
		"""
		This hook checks host, credentials and content of every request.
		"""
		# Check the destination again, also for plain HTTP without a tunnel
		host: str = flow.request.host
		kind: str | None = self.config.kind(host)
		if kind is None or flow.request.port not in ALLOWED_PORTS:
			self.log.write("blocked", host=host, reason="host not allowed")
			block(flow, f"{host} is not allowed")
			return

		# Refuse a Host header that names another host (domain fronting)
		named: str = flow.request.host_header or host
		if named.split(":")[0].lower().rstrip(".") != host.lower().rstrip("."):
			self.log.write("blocked", host=host, named=named, reason="host header")
			block(flow, f"the Host header {named} does not match {host}")
			return

		# Login hosts carry your own tokens on purpose
		if kind == "auth":
			self.log.write("allowed", host=host, method=flow.request.method, kind=kind)
			return

		# Provider hosts only take your own credentials
		if kind == "api":
			headers: dict[str, str] = {
				k.lower(): v for k, v in flow.request.headers.items()
			}
			found: list[str] = extract(headers, dict(flow.request.query.items()))
			if self.credentials.foreign(found):
				self.log.write(
					"blocked",
					host=host,
					path=flow.request.path[:80],
					reason="foreign credential",
				)
				block(flow, f"a credential that is not yours was sent to {host}")
				return

		# Mask sensitive data in the URL, the headers and the body
		findings: list[Finding] = self.mask_request(flow.request)
		action: str = "masked" if findings else "allowed"
		self.log.write(
			action,
			host=host,
			method=flow.request.method,
			path=flow.request.path[:80],
			kind=kind,
			**summary(findings),
		)

	def mask_request(self, request: http.Request) -> list[Finding]:
		"""
		This method masks the path, the header values except credentials and
		the body of a request, and returns the findings.
		"""
		# Mask the path and query; your own API keys may stay in the URL
		path, findings = self.masker.mask(request.path, frozenset(self.credentials.own))
		request.path = path

		# Mask header values, keeping credential headers untouched
		for name in set(request.headers.keys()):
			if name.lower() in CREDENTIAL_HEADERS:
				continue
			values: list[str] = []
			for value in request.headers.get_all(name):
				masked, found = self.masker.mask(value)
				values.append(masked)
				findings += found
			request.headers.set_all(name, values)

		# Mask the body byte for byte: Latin-1 keeps every byte as it is
		content: bytes | None = request.get_content(strict=False)
		if content:
			body, found = self.masker.mask(content.decode("latin-1"))
			if found:
				request.set_content(body.encode("latin-1"))
				findings += found
		return findings

	def responseheaders(self, flow: http.HTTPFlow) -> None:
		"""
		This hook streams server-sent events, so model output arrives at once.
		"""
		kind: str = (
			flow.response.headers.get("content-type", "") if flow.response else ""
		)
		if kind.startswith("text/event-stream"):
			flow.response.stream = True

	def response(self, flow: http.HTTPFlow) -> None:
		"""
		This hook learns new tokens from login and refresh responses.
		"""
		if self.config.kind(flow.request.host) != "auth" or flow.response is None:
			return
		if flow.response.status_code == 200 and flow.response.text:
			learned: int = self.credentials.learn_token_response(flow.response.text)
			if learned:
				self.log.write("learned", host=flow.request.host, credentials=learned)

	def websocket_message(self, flow: http.HTTPFlow) -> None:
		"""
		This hook masks text messages the agent sends over a WebSocket.
		"""
		message = flow.websocket.messages[-1] if flow.websocket else None
		if message is None or not message.from_client or not message.is_text:
			return
		text, findings = self.masker.mask(message.text)
		if findings:
			message.text = text
			self.log.write(
				"masked",
				host=flow.request.host,
				channel="websocket",
				**summary(findings),
			)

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
