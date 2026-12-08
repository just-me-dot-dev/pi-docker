#!/usr/bin/env -S uv run

"""
Tests for the allow file that applies without a restart.
"""

import asyncio
import json
import os
from pathlib import Path

from mitmproxy import http
from mitmproxy.test import tflow, tutils

from pi_gate.addon import Gate
from pi_gate.allowlist import AllowList, parse_hosts
from pi_gate.config import Config


def post(host: str) -> http.HTTPFlow:
	"""
	This function builds a POST flow with a body to host.
	"""
	req: http.Request = tutils.treq(
		host=host, port=443, scheme=b"https", path=b"/v1/items", content=b"{}"
	)
	req.method = "POST"
	req.headers["host"] = host
	return tflow.tflow(req=req)


def make_gate(tmp_path: Path) -> Gate:
	"""
	This function returns a level 2 gate with an allow file in tmp_path.
	"""
	(tmp_path / "providers.txt").write_text("anthropic api.anthropic.com\n")
	(tmp_path / "auth.json").write_text(json.dumps({}))
	env: dict[str, str] = {
		"PI_GATE_PROVIDERS_FILE": str(tmp_path / "providers.txt"),
		"PI_GATE_AUTH_FILE": str(tmp_path / "auth.json"),
		"PI_GATE_ALLOW_FILE": str(tmp_path / "allow.txt"),
		"PI_GATE_ALLOW_FILE_HINT": "~/.config/pi-docker/allow.txt",
	}
	return Gate(Config.from_env(env))


def blocked(flow: http.HTTPFlow) -> bool:
	"""
	This function tells whether the gate answered the flow with 403.
	"""
	return flow.response is not None and flow.response.status_code == 403


def test_parse_hosts() -> None:
	"""
	Comments, blank lines, case and trailing dots do not matter.
	"""
	text: str = "# my hosts\nAPI.Example.com  # the api\n\nother.example.org.\n"
	assert parse_hosts(text) == {"api.example.com", "other.example.org"}


def test_missing_file_allows_nothing(tmp_path: Path) -> None:
	"""
	A file that does not exist allows no host.
	"""
	assert AllowList(tmp_path / "none.txt").hosts() == frozenset()


def test_an_edit_applies_without_a_restart(tmp_path: Path) -> None:
	"""
	A host added to the file is allowed on the next request, and a host
	removed from it, for example a typo, is blocked again.
	"""
	gate: Gate = make_gate(tmp_path)
	file: Path = tmp_path / "allow.txt"

	# A host that is not in the file is blocked
	first: http.HTTPFlow = post("api.example.com")
	asyncio.run(gate.request(first))
	assert blocked(first)

	# Adding it allows it
	file.write_text("api.example.com\n")
	second: http.HTTPFlow = post("api.example.com")
	asyncio.run(gate.request(second))
	assert second.response is None

	# A typo is fixed by replacing the line, even within the same second
	file.write_text("api.exmaple.com\n")
	os.utime(file, (1, 1))
	third: http.HTTPFlow = post("api.example.com")
	asyncio.run(gate.request(third))
	assert blocked(third)


def test_hint_names_the_file_and_the_command(tmp_path: Path) -> None:
	"""
	A refusal tells the user both ways: the file and the restart.
	"""
	gate: Gate = make_gate(tmp_path)
	flow: http.HTTPFlow = post("api.example.com")
	asyncio.run(gate.request(flow))
	text: bytes = flow.response.content
	assert b"add the line `api.example.com` to ~/.config/pi-docker/allow.txt" in text
	assert b"pi-docker --allow api.example.com -c" in text
