#!/usr/bin/env -S uv run

"""
Masking on the wire: secrets and personal data in requests and WebSocket
messages are replaced with placeholders before they leave.
"""

import json

from mitmproxy import http
from mitmproxy.websocket import WebSocketMessage

from pi_gate.detect.credentials import CredentialStore
from pi_gate.detect.dlp import Finding, Masker

# Headers that carry credentials. They are pinned on provider hosts and never
# masked, because they must reach the host they belong to.
CREDENTIAL_HEADERS: frozenset[str] = frozenset(
	{"authorization", "x-api-key", "api-key", "x-goog-api-key", "proxy-authorization"}
)


def summary(findings: list[Finding]) -> dict[str, int]:
	"""
	This function counts the findings per kind.
	"""
	counts: dict[str, int] = {}
	for finding in findings:
		counts[finding.kind] = counts.get(finding.kind, 0) + 1
	return counts


def require_same_syntax(original: bytes, masked: str) -> None:
	"""
	This function raises an error when masking turned a valid JSON body into
	an invalid one. The gate then blocks the request, because a broken body is
	rejected by the provider and poisons the whole session.
	"""
	try:
		json.loads(original)
	except ValueError:
		return
	json.loads(masked)


class RequestMasker:
	"""
	This class masks what a request or message carries, keeping your own
	credentials where they must go.
	"""

	def __init__(self, masker: Masker, credentials: CredentialStore) -> None:
		"""
		Initialize RequestMasker.
		"""
		self.masker: Masker = masker
		self.credentials: CredentialStore = credentials

	def mask_request(self, request: http.Request, body: bool = True) -> list[Finding]:
		"""
		This method masks the path, the header values except credentials and
		the body of a request, and returns the findings. A body that is not
		text, such as a git pack, is left alone with body=False.
		"""
		# Mask the path and query; your own API keys may stay in the URL
		own: frozenset[str] = frozenset(self.credentials.own)
		path, findings = self.masker.mask(request.path, own)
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
		content: bytes | None = request.get_content(strict=True) if body else None
		if content:
			body, found = self.masker.mask(content.decode("latin-1"))
			if found:
				require_same_syntax(content, body)
				request.set_content(body.encode("latin-1"))
				findings += found
		return findings

	def mask_message(self, message: WebSocketMessage) -> list[Finding]:
		"""
		This method masks a text WebSocket message in place and returns the
		findings.
		"""
		text, findings = self.masker.mask(message.text)
		if findings:
			message.text = text
		return findings
