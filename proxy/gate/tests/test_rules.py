#!/usr/bin/env -S uv run

"""
Tests for the web rules of level 3.
"""

from pathlib import Path

import pytest

from pi_gate.rules import RuleBook, append_rule, parse_rule, rule_for


def book(tmp_path: Path, *lines: str) -> RuleBook:
	"""
	This function returns a rule book with one file holding the lines.
	"""
	file: Path = tmp_path / "allow.txt"
	file.write_text("\n".join(lines) + "\n")
	return RuleBook([file, tmp_path / "missing.txt"])


@pytest.mark.parametrize(
	("line", "method", "host", "path", "expected"),
	[
		("example.com", "GET", "example.com", "/a/b", "allow"),
		("example.com", "POST", "example.com", "/a", None),
		("example.com", "GET", "www.example.com", "/", None),
		("*.example.com", "GET", "www.example.com", "/", "allow"),
		("*.example.com", "GET", "example.com", "/", None),
		(
			"docs.python.org/3/*",
			"GET",
			"docs.python.org",
			"/3/library/json.html",
			"allow",
		),
		("docs.python.org/3/*", "GET", "docs.python.org", "/2/index.html", None),
		("docs.python.org/3/*", "GET", "docs.python.org", "/3/?q=/x", "allow"),
		("example.com/exact", "GET", "example.com", "/exact?x=1", "allow"),
		("POST api.example.com/v1/*", "POST", "api.example.com", "/v1/items", "allow"),
		("POST api.example.com/v1/*", "GET", "api.example.com", "/v1/items", None),
		("* api.example.com", "DELETE", "api.example.com", "/x", "allow"),
		("!pastebin.com", "GET", "pastebin.com", "/", "deny"),
		("# comment only", "GET", "example.com", "/", None),
	],
)
def test_decide(
	tmp_path: Path, line: str, method: str, host: str, path: str, expected: str | None
) -> None:
	"""
	Hosts, subdomains, paths and methods match as documented.
	"""
	assert book(tmp_path, line).decide(method, host, path) == expected


def test_deny_wins(tmp_path: Path) -> None:
	"""
	A deny rule beats an allow rule for the same host.
	"""
	assert (
		book(tmp_path, "pastebin.com", "!pastebin.com").decide(
			"GET", "pastebin.com", "/"
		)
		== "deny"
	)


def test_broken_lines_are_ignored() -> None:
	"""
	Lines with too many fields or no host are not rules.
	"""
	assert parse_rule("GET POST example.com") is None
	assert parse_rule("/path/only") is None


def test_rules_reload_when_the_file_changes(tmp_path: Path) -> None:
	"""
	An approval written to the file applies to the next request.
	"""
	rules: RuleBook = book(tmp_path)
	assert rules.decide("GET", "example.com", "/") is None
	append_rule(tmp_path / "allow.txt", "example.com")
	assert rules.decide("GET", "example.com", "/") == "allow"


def test_rule_for_choices() -> None:
	"""
	Each lasting choice writes the matching rule; reading methods are implied.
	"""
	assert (
		rule_for("path", "GET", "docs.python.org", "/3/library/json.html?x=1")
		== "docs.python.org/3/library/*"
	)
	assert rule_for("domain", "GET", "example.com", "/a") == "example.com"
	assert rule_for("domain", "POST", "example.com", "/a") == "POST example.com"
	assert rule_for("block", "GET", "pastebin.com", "/") == "!pastebin.com"
	assert rule_for("once", "GET", "example.com", "/") is None


def test_new_file_gets_a_header(tmp_path: Path) -> None:
	"""
	A new rule file explains its format before the first rule.
	"""
	file: Path = tmp_path / "projects" / "demo.txt"
	append_rule(file, "example.com")
	text: str = file.read_text()
	assert text.startswith("# pi-docker web rules")
	assert text.endswith("example.com\n")
