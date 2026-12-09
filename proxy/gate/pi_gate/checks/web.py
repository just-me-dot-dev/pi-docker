#!/usr/bin/env -S uv run

"""
The read-only web: hosts that are not allowed may be read, but nothing may be
sent to them, neither in a body nor hidden in URLs and headers.
"""

from mitmproxy import http

from pi_gate.checks.block import allow_hint, block
from pi_gate.config import Config
from pi_gate.eventlog import EventLog

# Methods that only read. Every other method sends data and needs a host that
# was allowed with --allow.
READ_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})


def is_write(request: http.Request) -> bool:
	"""
	This function tells whether a request sends data: a method other than GET
	and HEAD, a body, or trailers.
	"""
	return (
		request.method.upper() not in READ_METHODS
		or bool(request.raw_content)
		or request.trailers is not None
	)


def header_bytes(request: http.Request) -> int:
	"""
	This function returns the size of all header names and values of a
	request.
	"""
	return sum(len(k) + len(v) for k, v in request.headers.items(multi=True))


class ReadOnlyWeb:
	"""
	This class lets requests to web hosts pass only when they read, and keeps
	the budget of data a session may send in URLs and headers.
	"""

	def __init__(self, config: Config, log: EventLog) -> None:
		"""
		Initialize ReadOnlyWeb with an empty budget.
		"""
		self.config: Config = config
		self.log: EventLog = log
		self.spent: int = 0

	def allows(self, flow: http.HTTPFlow) -> bool:
		"""
		This method lets a request pass only when it reads: a GET or HEAD
		without a body or trailers, no WebSocket, a short URL, small headers
		and within the session's budget for data in URLs and headers. It blocks
		the flow with a hint for the user and returns False otherwise.
		"""
		# Sending data needs a host the user allowed
		request: http.Request = flow.request
		host: str = request.host
		method: str = request.method.upper()
		hint: str = allow_hint(host, self.config.allow_file_hint)
		if is_write(request):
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
		if self.spent + cost > self.config.web_budget:
			self.log.write("blocked", host=host, reason="web budget")
			block(
				flow,
				"this session sent its budget of "
				f"{self.config.web_budget // 1024} KiB in URLs and headers to hosts "
				"that are not allowed; many reads can carry data out too.",
				"start a new session to read more, or allow the host: " + hint,
			)
			return False
		self.spent += cost
		return True
