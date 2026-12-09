#!/usr/bin/env -S uv run

"""
Provider pinning on the wire: provider hosts take only your own credentials,
login hosts only refreshes of your own token, and the tokens of those
refreshes become yours.
"""

from pathlib import Path

from mitmproxy import http

from pi_gate.checks.block import block
from pi_gate.checks.web import ReadOnlyWeb, is_write
from pi_gate.detect.credentials import (
	KEY_HEADERS,
	KEY_PARAMS,
	CredentialStore,
	extract,
	from_body,
	parse_body,
)
from pi_gate.detect.dlp import Masker
from pi_gate.eventlog import EventLog
from pi_gate.known import add_known

# Set on a flow that refreshes your token, so its response is learned
REFRESH: str = "pi_gate_refresh"

# Why a request to a provider or login host is refused, by log reason
REASONS: dict[str, str] = {
	"foreign credential": "a credential that is not yours was sent to {host}",
	"repeated credential": "a credential appears twice in a request to {host}",
	"missing credential": "an upload to {host} carries none of your credentials",
}

# What a login host may receive during a session: a refresh of your token
LOGIN_HINT: str = (
	"log in again with `pi-docker --login`; during a session, login hosts only "
	"take refreshes of your own token."
)


def credentials_of(request: http.Request) -> list[str] | None:
	"""
	This function returns every credential a request carries in its headers,
	its query and the top-level fields of its body. It returns None when a
	credential header or parameter appears twice, because the gate and the
	server could read different ones.
	"""
	# Refuse repeated credential headers and parameters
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


class CredentialCheck:
	"""
	This class checks the credentials of requests to provider and login
	hosts, and learns your new tokens from refreshes.
	"""

	def __init__(
		self,
		credentials: CredentialStore,
		known_file: Path | None,
		masker: Masker,
		web: ReadOnlyWeb,
		log: EventLog,
	) -> None:
		"""
		Initialize CredentialCheck. Reads of login hosts follow the rules of
		the web.
		"""
		self.credentials: CredentialStore = credentials
		self.known_file: Path | None = known_file
		self.masker: Masker = masker
		self.web: ReadOnlyWeb = web
		self.log: EventLog = log

	def refuse(self, flow: http.HTTPFlow, why: str) -> None:
		"""
		This method blocks a request to a provider or login host and logs it
		without the values.
		"""
		path: str = self.masker.mask(flow.request.path)[0]
		self.log.write("blocked", host=flow.request.host, path=path[:80], reason=why)
		block(flow, REASONS[why].format(host=flow.request.host))

	def allows_provider(self, flow: http.HTTPFlow) -> bool:
		"""
		This method checks that a provider request carries only your own
		credentials, and at least one when it sends data. It blocks the flow
		and returns False otherwise.
		"""
		found: list[str] | None = credentials_of(flow.request)
		if found is None:
			self.refuse(flow, "repeated credential")
			return False
		if self.credentials.foreign(found):
			self.refuse(flow, "foreign credential")
			return False
		if is_write(flow.request) and not found:
			self.refuse(flow, "missing credential")
			return False
		return True

	def allows_login(self, flow: http.HTTPFlow) -> bool:
		"""
		This method lets a request to a login host pass only when it reads, or
		when it refreshes one of your own tokens. A new login happens with
		pi-docker --login, outside the gate. It blocks the flow and returns
		False otherwise.
		"""
		# Reads follow the rules of the web
		request: http.Request = flow.request
		found: list[str] | None = credentials_of(request)
		if found is None or self.credentials.foreign(found):
			self.refuse(flow, "foreign credential")
			return False
		if not is_write(request):
			return self.web.allows(flow)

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
		flow.metadata[REFRESH] = True
		return True

	def learn(self, flow: http.HTTPFlow) -> None:
		"""
		This method learns new tokens from a successful refresh of your own
		token, and remembers them for later sessions.
		"""
		if not flow.metadata.get(REFRESH) or flow.response.status_code != 200:
			return
		learned: set[str] = self.credentials.learn_token_response(
			flow.response.get_text(strict=False) or ""
		)
		if not learned:
			return
		if self.known_file is not None:
			add_known(self.known_file, learned)
		self.log.write("learned", host=flow.request.host, credentials=len(learned))
