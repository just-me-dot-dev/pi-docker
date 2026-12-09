#!/usr/bin/env -S uv run

"""
The mitmproxy addon of pi-docker levels 2 and 3. Every request leaves the
container only through it. Every hook fails closed: when the gate cannot
judge a request, the request does not leave.
"""

import asyncio
import json
import os

from mitmproxy import http, tcp, udp
from mitmproxy.proxy import server_hooks

from pi_gate.allowlist import AllowList
from pi_gate.config import Config
from pi_gate.credentials import (
	KEY_HEADERS,
	KEY_PARAMS,
	CredentialStore,
	extract,
	from_body,
	parse_body,
)
from pi_gate.destination import is_public, resolve
from pi_gate.dlp import Finding, Masker
from pi_gate.eventlog import EventLog
from pi_gate.guard import Guard, looks_textual, readable_text
from pi_gate.state import add_known, read_known

# Ports pi may reach: HTTPS and plain HTTP
ALLOWED_PORTS: frozenset[int] = frozenset({443, 80})

# Methods that only read. Every other method sends data and needs a host that
# was allowed with --allow.
READ_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})

# Headers that carry credentials. They are pinned on provider hosts and never
# masked, because they must reach the host they belong to.
CREDENTIAL_HEADERS: frozenset[str] = frozenset(
	{"authorization", "x-api-key", "api-key", "x-goog-api-key", "proxy-authorization"}
)

# Larger responses are cut before pi-guard reads them, and the agent gets only
# the part pi-guard read
GUARD_MAX_BYTES: int = 2_000_000

# Why a request to a provider or login host is refused, by log reason
CREDENTIAL_REASONS: dict[str, str] = {
	"foreign credential": "a credential that is not yours was sent to {host}",
	"repeated credential": "a credential appears twice in a request to {host}",
	"missing credential": "an upload to {host} carries none of your credentials",
}

# What a login host may receive during a session: a refresh of your token
LOGIN_HINT: str = (
	"log in again with `pi-docker --login`; during a session, login hosts only "
	"take refreshes of your own token."
)


def block(flow: http.HTTPFlow, reason: str, hint: str = "") -> None:
	"""
	This function answers a request with 403, the reason and, when there is
	one, what the user can do about it. The agent sees the text and can pass
	it on, so the hint is a ready command.
	"""
	text: str = f"pi-docker blocked this request: {reason}\n"
	if hint:
		text += f"Tell the user: {hint}\n"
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


def allow_hint(host: str, file: str) -> str:
	"""
	This function returns what the user can do to let pi send data to a
	host: edit the allow file, which applies at once, or restart the session
	with the host as an option.
	"""
	hint: str = ""
	if file:
		hint = f"add the line `{host}` to {file}, which applies at once, or "
	return (
		f"only if you expected pi to send data to {host}: {hint}exit pi and run "
		f"`pi-docker --allow {host} -c` in the project folder "
		"(-c continues this session, --save keeps the host). A prompt "
		"injection asks for exactly this."
	)


def header_bytes(request: http.Request) -> int:
	"""
	This function returns the size of all header names and values of a
	request.
	"""
	return sum(len(k) + len(v) for k, v in request.headers.items(multi=True))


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
		# Save the configuration and set up the parts
		self.config: Config = config
		self.masker: Masker = Masker(config.categories)
		self.log: EventLog = EventLog(config.log_path)
		self.web_spent: int = 0

		# Learn your own credentials from pi's login, as far as you accepted
		# it, and from passed variables
		self.credentials: CredentialStore = CredentialStore()
		known: set[str] | None = None
		if config.known_file is not None:
			known = read_known(config.known_file)
		untrusted: int = self.credentials.load_auth_file(config.auth_file, known)
		self.credentials.add(
			os.environ.get(name, "") for name in config.credential_envs
		)

		# The allow file on the host, read again when it changes
		self.allowed: AllowList = AllowList(config.allow_file)

		# Level 3: pi-guard
		self.guard: Guard | None = None
		if config.level >= 3 and config.guard_dir is not None:
			self.guard = Guard(config.guard_dir)

		# Record the start
		self.log.write(
			"start",
			level=config.level,
			hosts=" ".join(
				sorted(
					config.api_hosts
					| config.auth_hosts
					| config.extra_hosts
					| self.allowed.hosts()
				)
			),
			dlp=" ".join(config.categories),
			credentials=len(self.credentials.own),
			untrusted=untrusted,
			guard="on" if self.guard else "off",
		)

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
			if flow.request.port not in ALLOWED_PORTS:
				host: str = flow.request.host
				self.log.write(
					"blocked", host=host, port=flow.request.port, reason="port"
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
			await self.check_request(flow)
		except Exception as error:
			self.fail(flow, error)

	async def check_request(self, flow: http.HTTPFlow) -> None:
		"""
		This method checks one request and blocks it when it may not leave.
		"""
		# Check the port again, also for plain HTTP without a tunnel
		request: http.Request = flow.request
		host: str = request.host
		if request.port not in ALLOWED_PORTS:
			self.log.write("blocked", host=host, reason="port")
			block(flow, f"port {request.port} is not allowed")
			return
		kind: str = self.kind(host)
		flow.metadata["pi_gate_kind"] = kind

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
			if self.login_request(flow):
				self.log.write("allowed", host=host, method=request.method, kind=kind)
			return

		# Provider hosts only take your own credentials, and no cookies
		if kind == "api":
			if not self.own_credentials(flow):
				return
			if "cookie" in request.headers:
				del request.headers["cookie"]

		# Other web hosts are read-only
		if kind == "web" and not self.read_only(flow):
			return

		# Mask sensitive data in the URL, the headers and the body
		findings: list[Finding] = self.mask_request(request)
		self.log.write(
			"masked" if findings else "allowed",
			host=host,
			method=request.method,
			path=request.path[:80],
			kind=kind,
			**summary(findings),
		)

	def is_write(self, request: http.Request) -> bool:
		"""
		This method tells whether a request sends data: a method other than
		GET and HEAD, a body, or trailers.
		"""
		return (
			request.method.upper() not in READ_METHODS
			or bool(request.raw_content)
			or request.trailers is not None
		)

	def credentials_of(self, flow: http.HTTPFlow) -> list[str] | None:
		"""
		This method returns every credential a request carries in its headers,
		its query and the top-level fields of its body. It returns None when a
		credential header or parameter appears twice, because the gate and the
		server could read different ones.
		"""
		# Refuse repeated credential headers and parameters
		request: http.Request = flow.request
		for name in KEY_HEADERS:
			if len(request.headers.get_all(name)) > 1:
				return None
		for name in KEY_PARAMS:
			if len(request.query.get_all(name)) > 1:
				return None

		# Collect them from every place
		headers: dict[str, str] = {k.lower(): v for k, v in request.headers.items()}
		found: list[str] = extract(headers, dict(request.query.items()))
		body: bytes = request.get_content(strict=True) or b""
		found += from_body(body, request.headers.get("content-type", ""))
		return found

	def refuse_credentials(self, flow: http.HTTPFlow, why: str) -> None:
		"""
		This method blocks a request to a provider or login host and logs it
		without the values.
		"""
		path: str = self.masker.mask(flow.request.path)[0]
		self.log.write("blocked", host=flow.request.host, path=path[:80], reason=why)
		block(flow, CREDENTIAL_REASONS[why].format(host=flow.request.host))

	def own_credentials(self, flow: http.HTTPFlow) -> bool:
		"""
		This method checks that a provider request carries only your own
		credentials, and at least one when it sends data. It blocks the flow
		and returns False otherwise.
		"""
		found: list[str] | None = self.credentials_of(flow)
		if found is None:
			self.refuse_credentials(flow, "repeated credential")
			return False
		if self.credentials.foreign(found):
			self.refuse_credentials(flow, "foreign credential")
			return False
		if self.is_write(flow.request) and not found:
			self.refuse_credentials(flow, "missing credential")
			return False
		return True

	def login_request(self, flow: http.HTTPFlow) -> bool:
		"""
		This method lets a request to a login host pass only when it reads, or
		when it refreshes one of your own tokens. A new login happens with
		pi-docker --login, outside the gate. It blocks the flow and returns
		False otherwise.
		"""
		# Reads follow the rules of the web
		request: http.Request = flow.request
		found: list[str] | None = self.credentials_of(flow)
		if found is None or self.credentials.foreign(found):
			self.refuse_credentials(flow, "foreign credential")
			return False
		if not self.is_write(request):
			return self.read_only(flow)

		# Writes must be a refresh grant with your own refresh token
		fields = parse_body(
			request.get_content(strict=True) or b"",
			request.headers.get("content-type", ""),
		)
		refresh: bool = (
			request.method.upper() == "POST"
			and fields is not None
			and fields.get("grant_type") == "refresh_token"
			and self.credentials.is_own(fields.get("refresh_token"))
		)
		if not refresh:
			self.log.write(
				"blocked", host=request.host, method=request.method, reason="login"
			)
			block(
				flow,
				f"{request.method} {request.host} is not a refresh of your own token.",
				LOGIN_HINT,
			)
			return False
		flow.metadata["pi_gate_refresh"] = True
		return True

	def read_only(self, flow: http.HTTPFlow) -> bool:
		"""
		This method lets a request to a web host pass only when it reads: a
		GET or HEAD without a body or trailers, no WebSocket, a short URL,
		small headers and within the session's budget for data in URLs and
		headers. It blocks the flow with a hint for the user and returns False
		otherwise.
		"""
		request: http.Request = flow.request
		host: str = request.host
		method: str = request.method.upper()
		hint: str = allow_hint(host, self.config.allow_file_hint)

		# Sending data needs a host the user allowed
		if self.is_write(request):
			self.log.write("blocked", host=host, method=method, reason="write")
			block(
				flow,
				f"{method} {host}{request.path[:60]} would send data, and the "
				"web is read-only for hosts that are not allowed.",
				hint,
			)
			return False

		# A WebSocket is a channel in both directions
		if request.headers.get("upgrade", "").lower() == "websocket":
			self.log.write("blocked", host=host, reason="websocket")
			block(flow, f"{host} wants a WebSocket, which can send data.", hint)
			return False

		# A long URL or large headers can carry data out
		if len(request.pretty_url) > self.config.max_url:
			self.log.write("blocked", host=host, reason="long url")
			block(
				flow,
				f"the URL is longer than {self.config.max_url} characters and "
				"could carry data out.",
				hint,
			)
			return False
		size: int = header_bytes(request)
		if size > self.config.max_headers:
			self.log.write("blocked", host=host, reason="large headers", size=size)
			block(
				flow,
				f"the headers are larger than {self.config.max_headers} bytes and "
				"could carry data out.",
				hint,
			)
			return False

		# Many small reads add up: count what URLs and headers carry
		cost: int = len(request.pretty_url) + size
		if self.web_spent + cost > self.config.web_budget:
			self.log.write("blocked", host=host, reason="web budget")
			block(
				flow,
				"this session sent its budget of "
				f"{self.config.web_budget // 1024} KiB in URLs and headers to hosts "
				"that are not allowed; many reads can carry data out too.",
				"start a new session to read more, or allow the host: " + hint,
			)
			return False
		self.web_spent += cost
		return True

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
		content: bytes | None = request.get_content(strict=True)
		if content:
			body, found = self.masker.mask(content.decode("latin-1"))
			if found:
				self.require_same_syntax(content, body)
				request.set_content(body.encode("latin-1"))
				findings += found
		return findings

	def require_same_syntax(self, original: bytes, masked: str) -> None:
		"""
		This method raises an error when masking turned a valid JSON body into
		an invalid one. The gate then blocks the request, because a broken body
		is rejected by the provider and poisons the whole session.
		"""
		try:
			json.loads(original)
		except ValueError:
			return
		json.loads(masked)

	async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
		"""
		This hook refuses connections from web requests to addresses that are
		not on the public internet: your network, the host, the cloud metadata
		service. It connects to the address it checked, so a second DNS answer
		cannot point elsewhere. Hosts you allowed may be private.
		"""
		try:
			await self.check_destination(data)
		except Exception as error:
			data.server.error = f"pi-docker could not check the destination: {error}"
			self.log.write("blocked", reason="destination", error=type(error).__name__)

	async def check_destination(
		self, data: server_hooks.ServerConnectionHookData
	) -> None:
		"""
		This method resolves the destination of a connection and refuses it
		when any of its addresses is not public.
		"""
		# Only web hosts are limited to the public internet
		if data.server.address is None:
			return
		host: str = str(data.server.address[0])
		port: int = int(data.server.address[1])
		if self.kind(host) != "web":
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

	def must_scan(self, flow: http.HTTPFlow) -> bool:
		"""
		This method tells whether pi-guard reads a response: web content at
		level 3, unless the host is trusted.
		"""
		kind: str | None = flow.metadata.get("pi_gate_kind")
		trusted: bool = flow.request.host.lower() in self.config.trust_hosts
		return kind in ("web", "extra") and self.guard is not None and not trusted

	def responseheaders(self, flow: http.HTTPFlow) -> None:
		"""
		This hook streams server-sent events, so model output arrives at once.
		Responses pi-guard must read are never streamed.
		"""
		try:
			kind: str = (
				flow.response.headers.get("content-type", "") if flow.response else ""
			)
			if kind.startswith("text/event-stream") and not self.must_scan(flow):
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
			await self.check_response(flow)
		except Exception as error:
			self.fail(flow, error)

	async def check_response(self, flow: http.HTTPFlow) -> None:
		"""
		This method learns tokens and scans web content of one response.
		"""
		if flow.response is None or flow.response.stream:
			return
		if flow.metadata.get("pi_gate_blocked"):
			return

		# Learn new tokens only from refreshes of your own token
		refreshed: bool = bool(flow.metadata.get("pi_gate_refresh"))
		if refreshed and flow.response.status_code == 200:
			learned: set[str] = self.credentials.learn_token_response(
				flow.response.get_text(strict=False) or ""
			)
			if learned:
				if self.config.known_file is not None:
					add_known(self.config.known_file, learned)
				self.log.write(
					"learned", host=flow.request.host, credentials=len(learned)
				)

		# Check web content for prompt injections
		if self.must_scan(flow):
			await self.check_injection(flow)

	async def check_injection(self, flow: http.HTTPFlow) -> None:
		"""
		This method scores a web response with pi-guard and blocks it when it
		is flagged. Whether a response is text is decided by its bytes, not by
		its content type. A response longer than what pi-guard read reaches the
		agent cut to that part.
		"""
		# Read every response that is text, up to a size limit
		content_type: str = flow.response.headers.get("content-type", "").lower()
		content: bytes = flow.response.get_content(strict=False) or b""
		if not looks_textual(content):
			return
		text: str = readable_text(
			content[:GUARD_MAX_BYTES].decode("utf-8", "replace"), content_type
		)
		if not text:
			return

		# Score it without blocking other requests
		url: str = flow.request.pretty_url
		host: str = flow.request.host
		try:
			verdict = await asyncio.to_thread(self.guard.scan, text)
		except RuntimeError as error:
			self.log.write("blocked", url=url[:120], reason="guard unavailable")
			block(flow, str(error))
			return
		score: float = round(verdict.score, 3)

		# Flagged: block without repeating the text to the agent; the log and
		# the wrapper show it to the user
		if verdict.score >= self.config.guard_threshold:
			self.log.write(
				"flagged", url=url[:120], score=score, excerpt=verdict.excerpt[:200]
			)
			block(
				flow,
				f"pi-guard found a likely prompt injection in this page (score "
				f"{score}) and did not deliver it. Do not try to get this page "
				"another way.",
				"pi-docker shows the flagged sentence when the session ends; if "
				f"the page is fine, restart the session with `pi-docker --trust "
				f"{host} -c` in the project folder.",
			)
			return

		# Deliver only what pi-guard read
		if not verdict.complete or len(content) > GUARD_MAX_BYTES:
			note: str = (
				f"\n\n[pi-docker: page cut after {len(verdict.scanned)} characters "
				"of text; pi-guard read only this part]\n"
			)
			flow.response.set_text(verdict.scanned + note)
			flow.response.headers["content-type"] = "text/plain; charset=utf-8"
			self.log.write(
				"cut", url=url[:120], score=score, chars=len(verdict.scanned)
			)
			return
		self.log.write("scanned", url=url[:120], score=score)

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
			text, findings = self.masker.mask(message.text)
			if findings:
				message.text = text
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
