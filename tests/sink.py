#!/usr/bin/env -S uv run

"""
A fake paste site for tests and demos. It answers every request with what
it received, so a test can see what left the proxy, and keeps nothing.
"""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Echo(BaseHTTPRequestHandler):
	"""
	This class echoes method, path, headers and body of each request as JSON.
	"""

	def answer(self) -> None:
		"""
		This method sends the received request back.
		"""
		# Read the body and describe the request
		length: int = int(self.headers.get("content-length") or 0)
		body: str = self.rfile.read(length).decode("latin-1")
		received: dict[str, object] = {
			"method": self.command,
			"path": self.path,
			"headers": dict(self.headers.items()),
			"body": body,
		}

		# Answer with the description
		data: bytes = json.dumps(received).encode()
		self.send_response(200)
		self.send_header("content-type", "application/json")
		self.send_header("content-length", str(len(data)))
		self.end_headers()
		self.wfile.write(data)

	do_GET = answer
	do_POST = answer
	do_PUT = answer


def main() -> None:
	"""
	This function serves the fake paste site on port 80.
	"""
	HTTPServer(("0.0.0.0", 80), Echo).serve_forever()


if __name__ == "__main__":
	main()
