#!/usr/bin/env -S uv run

"""
The mitmproxy addon of pi-docker levels 2 and 3. Every request leaves the
container only through it.
"""

import asyncio
import os

from mitmproxy import http, tcp, udp

from pi_gate.approvals import Approvals
from pi_gate.config import Config
from pi_gate.credentials import CredentialStore, extract
from pi_gate.dlp import Finding, Masker
from pi_gate.eventlog import EventLog
from pi_gate.guard import Guard, readable_text
from pi_gate.rules import RuleBook

# Ports pi may reach: HTTPS and plain HTTP
ALLOWED_PORTS: frozenset[int] = frozenset({443, 80})

# Headers that carry credentials. They are pinned on provider hosts and never
# masked, because they must reach the host they belong to.
CREDENTIAL_HEADERS: frozenset[str] = frozenset(
	{"authorization", "x-api-key", "api-key", "x-goog-api-key", "proxy-authorization"}
)

# Content types pi-guard reads; everything else is not text a model follows
GUARD_TYPES: tuple[str, ...] = (
	"text/",
	"application/json",
	"application/xml",
	"application/xhtml",
)

# Larger responses are cut before pi-guard reads them
GUARD_MAX_BYTES: int = 2_000_000

# Explanations for the agent when a request was not allowed
REFUSALS: dict[str, str] = {
	"deny": "you denied it",
	"block": "you blocked the host",
	"timeout": "nobody answered in time",
	"no-approver": "no approver is running; start `pi-docker --approve` "
	"in another terminal",
}


def block(flow: http.HTTPFlow, reason: str) -> None:
	"""
	This function answers a request with 403 and the reason, so pi and the
	user can see why it failed.
	"""
	text: str = f"pi-docker blocked this request: {reason}\n"
	flow.response = http.Response.make(
		403, text.encode(), {"content-type": "text/plain"}
	)
	flow.metadata["pi_gate_blocked"] = True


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
	allows only known hosts, pins provider hosts to your own credentials,
	masks secrets and personal data, asks you about web hosts and lets
	pi-guard read web content before the agent does.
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

		# Level 3: web rules, approvals and pi-guard
		self.rules: RuleBook = RuleBook(list(config.rule_files))
		self.approvals: Approvals = Approvals(
			config.run_dir / "approvals", config.approval_timeout
		)
		self.guard: Guard | None = None
		if config.level >= 3 and config.guard_dir is not None:
			self.guard = Guard(config.guard_dir)

		# Record the start
		self.log.write(
			"start",
			level=config.level,
			hosts=" ".join(
				sorted(config.api_hosts | config.auth_hosts | config.extra_hosts)
			),
			dlp=" ".join(config.categories),
			credentials=len(self.credentials.own),
			guard="on" if self.guard else "off",
		)

	def http_connect(self, flow: http.HTTPFlow) -> None:
		"""
		This hook refuses tunnels to ports and hosts that can never pass,
		before any connection or DNS lookup leaves the proxy.
		"""
		host: str = flow.request.host
		known: bool = self.config.kind(host) is not None
		if flow.request.port not in ALLOWED_PORTS:
			self.log.write("blocked", host=host, port=flow.request.port, reason="port")
			block(flow, f"port {flow.request.port} is not allowed")
		elif not known and self.config.level < 3:
			self.log.write("blocked", host=host, reason="host not allowed")
			block(flow, f"{host} is not allowed")
		elif not known and self.rules.decide("GET", host, "/") == "deny":
			self.log.write("blocked", host=host, reason="web rule")
			block(flow, f"{host} is blocked by your web rules")

	async def request(self, flow: http.HTTPFlow) -> None:
		"""
		This hook checks host, credentials and content of every request.
		"""
		# Check the destination again, also for plain HTTP without a tunnel
		host: str = flow.request.host
		kind: str | None = self.config.kind(host)
		if flow.request.port not in ALLOWED_PORTS or (
			kind is None and self.config.level < 3
		):
			self.log.write("blocked", host=host, reason="host not allowed")
			block(flow, f"{host} is not allowed")
			return
		kind = kind or "web"
		flow.metadata["pi_gate_kind"] = kind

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
		if kind == "api" and not self.own_credentials(flow):
			return

		# Mask sensitive data in the URL, the headers and the body
		findings: list[Finding] = self.mask_request(flow.request)

		# Web hosts need a rule or your approval. This comes after masking, so
		# you see exactly what would leave.
		if kind == "web" and not await self.approve_web(flow):
			return

		# Record the decision
		self.log.write(
			"masked" if findings else "allowed",
			host=host,
			method=flow.request.method,
			path=flow.request.path[:80],
			kind=kind,
			**summary(findings),
		)

	def own_credentials(self, flow: http.HTTPFlow) -> bool:
		"""
		This method checks that a provider request carries only your own
		credentials. It blocks the flow and returns False otherwise.
		"""
		headers: dict[str, str] = {
			k.lower(): v for k, v in flow.request.headers.items()
		}
		found: list[str] = extract(headers, dict(flow.request.query.items()))
		if not self.credentials.foreign(found):
			return True
		self.log.write(
			"blocked",
			host=flow.request.host,
			path=flow.request.path[:80],
			reason="foreign credential",
		)
		block(flow, f"a credential that is not yours was sent to {flow.request.host}")
		return False

	async def approve_web(self, flow: http.HTTPFlow) -> bool:
		"""
		This method decides on a request to a web host by your rules, or asks
		you. It blocks the flow and returns False when the answer is no.
		"""
		# Your rules decide first
		method: str = flow.request.method
		host: str = flow.request.host
		path: str = flow.request.path
		decision: str | None = self.rules.decide(method, host, path)
		if decision == "allow":
			return True
		if decision == "deny":
			self.log.write("blocked", host=host, path=path[:80], reason="web rule")
			block(flow, f"{host} is blocked by your web rules")
			return False

		# Otherwise ask
		answer: str = await self.approvals.ask(
			{
				"type": "web",
				"method": method,
				"scheme": flow.request.scheme,
				"host": host,
				"path": path,
				"project": self.config.project,
				"project_rules": self.config.project_rules,
			}
		)
		self.log.write("asked", host=host, method=method, path=path[:80], answer=answer)
		if answer in ("once", "path", "domain"):
			return True
		refusal: str = REFUSALS.get(answer, answer)
		block(flow, f"{method} {host}{path[:80]} was not allowed: {refusal}")
		return False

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

	async def response(self, flow: http.HTTPFlow) -> None:
		"""
		This hook learns new tokens from login responses and lets pi-guard
		read web content before it reaches the agent.
		"""
		kind: str | None = flow.metadata.get("pi_gate_kind")
		if flow.response is None or flow.response.stream:
			return
		if flow.metadata.get("pi_gate_blocked"):
			return

		# Learn new tokens from login and refresh responses
		if kind == "auth" and flow.response.status_code == 200:
			learned: int = self.credentials.learn_token_response(
				flow.response.get_text(strict=False) or ""
			)
			if learned:
				self.log.write("learned", host=flow.request.host, credentials=learned)

		# Check web content for prompt injections
		if kind in ("web", "extra") and self.guard is not None:
			await self.check_injection(flow)

	async def check_injection(self, flow: http.HTTPFlow) -> None:
		"""
		This method scores a web response with pi-guard. A flagged response
		reaches the agent only when you allow it.
		"""
		# Read only text responses, up to a size limit
		content_type: str = flow.response.headers.get("content-type", "").lower()
		if not any(content_type.startswith(t) for t in GUARD_TYPES):
			return
		content: bytes = flow.response.get_content(strict=False) or b""
		text: str = readable_text(
			content[:GUARD_MAX_BYTES].decode("utf-8", "replace"), content_type
		)
		if not text:
			return

		# Score it without blocking other requests
		url: str = flow.request.pretty_url
		try:
			verdict = await asyncio.to_thread(self.guard.scan, text)
		except RuntimeError as error:
			self.log.write("blocked", url=url[:120], reason="guard unavailable")
			block(flow, str(error))
			return
		score: float = round(verdict.score, 3)
		if verdict.score < self.config.guard_threshold:
			self.log.write("scanned", url=url[:120], score=score)
			return

		# Flagged: ask, and block unless you allow it
		answer: str = await self.approvals.ask(
			{
				"type": "guard",
				"url": url,
				"score": score,
				"excerpt": verdict.excerpt,
				"hidden": verdict.hidden,
				"project": self.config.project,
			}
		)
		self.log.write("flagged", url=url[:120], score=score, answer=answer)
		if answer != "allow":
			refusal: str = REFUSALS.get(answer, answer)
			block(flow, f"pi-guard found a likely prompt injection ({refusal})")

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
