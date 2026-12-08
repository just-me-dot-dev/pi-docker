#!/usr/bin/env -S uv run

"""
Tests for the decisions of the mitmproxy addon.
"""

import asyncio
import json
from pathlib import Path

import pytest
from mitmproxy import http
from mitmproxy.test import tflow, tutils

from pi_gate.addon import Gate
from pi_gate.config import Config, parse_providers

OWN: str = "sk-ant-oat01-" + "own" * 10
FOREIGN: str = "sk-ant-api03-" + "evil" * 10
SECRET: str = "sk-proj-" + "Zx9_" * 12
PROVIDERS: str = "anthropic api.anthropic.com auth:platform.claude.com\n"


@pytest.fixture
def gate(tmp_path: Path) -> Gate:
	"""
	This fixture returns a level 2 gate for Anthropic with a known login and
	example.com as an extra host.
	"""
	providers: Path = tmp_path / "providers.txt"
	providers.write_text(PROVIDERS)
	auth: Path = tmp_path / "auth.json"
	auth.write_text(json.dumps({"anthropic": {"access": OWN}}))
	env: dict[str, str] = {
		"PI_GATE_PROVIDERS_FILE": str(providers),
		"PI_GATE_AUTH_FILE": str(auth),
		"PI_GATE_ALLOW": "example.com",
		"PI_GATE_LOG": str(tmp_path / "events.jsonl"),
	}
	return Gate(Config.from_env(env))


def request(
	host: str, path: str = "/", body: bytes = b"", **headers: str
) -> http.HTTPFlow:
	"""
	This function builds a POST flow to host over HTTPS.
	"""
	req: http.Request = tutils.treq(
		host=host, port=443, scheme=b"https", path=path.encode(), content=body
	)
	req.method = "POST"
	req.headers["host"] = host
	for name, value in headers.items():
		req.headers[name.replace("_", "-")] = value
	return tflow.tflow(req=req)


def blocked(flow: http.HTTPFlow) -> bool:
	"""
	This function tells whether the gate answered the flow with 403.
	"""
	return flow.response is not None and flow.response.status_code == 403


def test_parse_providers() -> None:
	"""
	Login hosts are split from API hosts.
	"""
	provider = parse_providers(PROVIDERS)["anthropic"]
	assert provider.hosts == ("api.anthropic.com",)
	assert provider.auth_hosts == ("platform.claude.com",)


def test_unknown_host_may_connect(gate: Gate) -> None:
	"""
	A tunnel to a host that is not allowed opens, because the request
	decides: reading is fine, sending is not.
	"""
	flow: http.HTTPFlow = request("pastebin.com")
	gate.http_connect(flow)
	assert flow.response is None


def test_other_port_is_blocked(gate: Gate) -> None:
	"""
	An allowed host on another port is refused.
	"""
	flow: http.HTTPFlow = request("api.anthropic.com")
	flow.request.port = 8443
	gate.http_connect(flow)
	assert blocked(flow)


def get(host: str, path: str = "/", **headers: str) -> http.HTTPFlow:
	"""
	This function builds a GET flow to host over HTTPS.
	"""
	flow: http.HTTPFlow = request(host, path, **headers)
	flow.request.method = "GET"
	return flow


def test_reading_any_host_is_allowed(gate: Gate) -> None:
	"""
	A GET to a host that is not on any list passes.
	"""
	flow: http.HTTPFlow = get("docs.python.org", "/3/library/json.html")
	asyncio.run(gate.request(flow))
	assert flow.response is None


def test_writing_to_a_web_host_is_blocked_with_a_hint(gate: Gate) -> None:
	"""
	A POST to a host that is not allowed is refused, and the answer holds the
	command the user needs.
	"""
	flow: http.HTTPFlow = request("pastebin.com", "/api/new", b"data")
	asyncio.run(gate.request(flow))
	assert blocked(flow)
	assert b"pi-docker --allow pastebin.com -c" in flow.response.content


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_other_writing_methods_are_blocked(gate: Gate, method: str) -> None:
	"""
	Every method except GET and HEAD counts as sending.
	"""
	flow: http.HTTPFlow = request("api.example.org", "/x")
	flow.request.method = method
	asyncio.run(gate.request(flow))
	assert blocked(flow)


def test_get_with_a_body_is_blocked(gate: Gate) -> None:
	"""
	A GET that carries a body is a POST in disguise.
	"""
	flow: http.HTTPFlow = get("docs.python.org")
	flow.request.content = b"data"
	asyncio.run(gate.request(flow))
	assert blocked(flow)


def test_websocket_to_a_web_host_is_blocked(gate: Gate) -> None:
	"""
	A WebSocket upgrade to a host that is not allowed is refused.
	"""
	flow: http.HTTPFlow = get("docs.python.org", upgrade="websocket")
	asyncio.run(gate.request(flow))
	assert blocked(flow)


def test_long_url_is_blocked(gate: Gate) -> None:
	"""
	A very long URL could carry data out and is refused.
	"""
	flow: http.HTTPFlow = get("docs.python.org", "/?q=" + "a" * 2000)
	asyncio.run(gate.request(flow))
	assert blocked(flow)


def test_allowed_host_may_receive_data(gate: Gate) -> None:
	"""
	A host given with --allow takes POST requests.
	"""
	flow: http.HTTPFlow = request("example.com", "/v1/items", b"{}")
	asyncio.run(gate.request(flow))
	assert flow.response is None


def test_secret_in_a_read_is_masked(gate: Gate) -> None:
	"""
	A secret in the query of a GET leaves the proxy masked.
	"""
	flow: http.HTTPFlow = get("docs.python.org", f"/?q={SECRET}")
	asyncio.run(gate.request(flow))
	assert SECRET not in flow.request.path


def test_own_credential_passes(gate: Gate) -> None:
	"""
	A request with your own token reaches the provider.
	"""
	flow: http.HTTPFlow = request(
		"api.anthropic.com", "/v1/messages", b"{}", authorization=f"Bearer {OWN}"
	)
	asyncio.run(gate.request(flow))
	assert flow.response is None


def test_foreign_credential_is_blocked(gate: Gate) -> None:
	"""
	An upload with an attacker's key to the provider is refused.
	"""
	flow: http.HTTPFlow = request(
		"api.anthropic.com", "/v1/files", b"data", x_api_key=FOREIGN
	)
	asyncio.run(gate.request(flow))
	assert blocked(flow)


def test_domain_fronting_is_blocked(gate: Gate) -> None:
	"""
	A Host header that names another host is refused.
	"""
	flow: http.HTTPFlow = request("api.anthropic.com", authorization=f"Bearer {OWN}")
	flow.request.headers["host"] = "pastebin.com"
	asyncio.run(gate.request(flow))
	assert blocked(flow)


def test_secrets_are_masked_in_body_path_and_headers(gate: Gate) -> None:
	"""
	A secret in the body, the URL or a header leaves the proxy masked.
	"""
	body: bytes = json.dumps({"messages": [{"content": f"KEY={SECRET}"}]}).encode()
	flow: http.HTTPFlow = request("example.com", f"/?q={SECRET}", body, x_note=SECRET)
	asyncio.run(gate.request(flow))
	assert flow.response is None
	assert SECRET not in flow.request.get_text()
	assert SECRET not in flow.request.path
	assert SECRET not in flow.request.headers["x-note"]
	assert json.loads(flow.request.get_text())


def test_own_token_stays_in_its_header(gate: Gate) -> None:
	"""
	Your own token is not masked in the Authorization header.
	"""
	flow: http.HTTPFlow = request(
		"api.anthropic.com", "/v1/messages", b"{}", authorization=f"Bearer {OWN}"
	)
	asyncio.run(gate.request(flow))
	assert flow.request.headers["authorization"] == f"Bearer {OWN}"


def test_login_host_is_not_masked_and_teaches_tokens(gate: Gate) -> None:
	"""
	A refresh request keeps its token, and the new token becomes yours.
	"""
	refresh: str = "sk-ant-ort01-" + "ref" * 10
	fresh: str = "sk-ant-oat01-" + "new" * 10
	body: bytes = json.dumps({"refresh_token": refresh}).encode()
	flow: http.HTTPFlow = request("platform.claude.com", "/v1/oauth/token", body)
	asyncio.run(gate.request(flow))
	assert refresh in flow.request.get_text()

	# Answer the refresh and use the new token
	flow.response = tutils.tresp(content=json.dumps({"access_token": fresh}).encode())
	asyncio.run(gate.response(flow))
	follow: http.HTTPFlow = request(
		"api.anthropic.com", "/v1/messages", b"{}", authorization=f"Bearer {fresh}"
	)
	asyncio.run(gate.request(follow))
	assert follow.response is None


def test_log_has_no_secrets(gate: Gate, tmp_path: Path) -> None:
	"""
	The decision log names the kinds, never the values.
	"""
	asyncio.run(gate.request(request("example.com", "/", f"x {SECRET}".encode())))
	log: str = (tmp_path / "events.jsonl").read_text()
	assert "openai-key" in log
	assert SECRET not in log
