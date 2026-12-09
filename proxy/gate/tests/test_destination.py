#!/usr/bin/env -S uv run

"""
Tests for the check that keeps web requests on the public internet.
"""

import asyncio
import json
from pathlib import Path

import pytest
from mitmproxy.connection import Server
from mitmproxy.proxy import server_hooks
from mitmproxy.test import tflow

from pi_gate.addon import Gate
from pi_gate.config import Config
from pi_gate.detect.addresses import is_public


@pytest.mark.parametrize(
	"address",
	[
		"10.0.0.1",
		"192.168.1.1",
		"172.17.0.1",
		"127.0.0.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"::1",
		"fd00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"224.0.0.1",
	],
)
def test_private_addresses_are_not_public(address: str) -> None:
	"""
	Your network, the host, link-local and shared ranges are refused.
	"""
	assert not is_public(address)


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "2606:4700::1111"])
def test_public_addresses_are_public(address: str) -> None:
	"""
	Addresses on the internet pass.
	"""
	assert is_public(address)


@pytest.fixture
def gate(tmp_path: Path) -> Gate:
	"""
	This fixture returns a level 2 gate with localhost as an allowed host.
	"""
	providers: Path = tmp_path / "providers.txt"
	providers.write_text("anthropic api.anthropic.com\n")
	auth: Path = tmp_path / "auth.json"
	auth.write_text(json.dumps({}))
	env: dict[str, str] = {
		"PI_GATE_PROVIDERS_FILE": str(providers),
		"PI_GATE_AUTH_FILE": str(auth),
		"PI_GATE_ALLOW": "localhost",
	}
	return Gate(Config.from_env(env))


def connect(gate: Gate, host: str) -> Server:
	"""
	This function runs the server_connect hook for host and returns the
	server connection.
	"""
	server: Server = Server(address=(host, 80))
	data = server_hooks.ServerConnectionHookData(
		server=server, client=tflow.tclient_conn()
	)
	asyncio.run(gate.server_connect(data))
	return server


def test_a_web_host_on_your_network_is_refused(gate: Gate) -> None:
	"""
	A read of a private address never connects.
	"""
	assert connect(gate, "10.0.0.1").error
	assert connect(gate, "169.254.169.254").error


def test_an_allowed_host_may_be_private(gate: Gate) -> None:
	"""
	A host the user allowed, such as a local model server, is reachable.
	"""
	assert not connect(gate, "localhost").error


def test_the_checked_address_is_pinned(
	gate: Gate, monkeypatch: pytest.MonkeyPatch
) -> None:
	"""
	The connection goes to the address that was checked, and TLS keeps the
	host name.
	"""

	async def resolve(host: str, port: int) -> list[str]:
		"""
		This function answers like a resolver with one public address.
		"""
		return ["93.184.215.14"]

	monkeypatch.setattr("pi_gate.checks.destination.resolve", resolve)
	server: Server = connect(gate, "example.com")
	assert not server.error
	assert server.address == ("93.184.215.14", 80)
	assert server.sni == "example.com"
