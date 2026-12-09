#!/usr/bin/env -S uv run

"""
Tests for the forge rules, the forges file and the forge check of the gate.
"""

import base64
import json
from pathlib import Path

import pytest
from mitmproxy import http
from mitmproxy.test import tflow, tutils

from pi_gate.addon import Gate
from pi_gate.config import Config
from pi_gate.detect.forge_rules import (
	api_repo,
	git_repo,
	judge_api,
	judge_git,
	judge_graphql,
	judge_push,
	parse_push,
)
from pi_gate.forge_cli import PLACEHOLDER, agent_env
from pi_gate.forges import parse_forges

TOKEN: str = "forge-secret-token-0123456789"
FORGES: str = f"""
[[forge]]
flavor = "gitea"
host = "code.home"
token = "{TOKEN}"
repos = ["jay/pi-docker"]

[[forge]]
flavor = "github"
host = "github.com"
token = "{TOKEN}gh"
repos = ["jay/Site"]
"""
ZERO: str = "0" * 40
OLD: str = "a" * 40
NEW: str = "b" * 40


def pkt(text: str) -> bytes:
	"""
	This function returns one pkt-line.
	"""
	data: bytes = text.encode()
	return f"{len(data) + 4:04x}".encode() + data


def push(*commands: tuple[str, str, str]) -> bytes:
	"""
	This function returns the start of a push: the commands, a flush and a
	pack header.
	"""
	lines: list[bytes] = []
	for number, (old, new, ref) in enumerate(commands):
		caps: str = "\0report-status side-band-64k" if number == 0 else ""
		lines.append(pkt(f"{old} {new} {ref}{caps}"))
	return b"".join(lines) + b"0000" + b"PACK\x00\x00\x00\x02"


@pytest.fixture
def gate(tmp_path: Path) -> Gate:
	"""
	This fixture returns a level 2 gate with a Gitea and a GitHub forge.
	"""
	providers: Path = tmp_path / "providers.txt"
	providers.write_text("anthropic api.anthropic.com\n")
	forges: Path = tmp_path / "forges.toml"
	forges.write_text(FORGES)
	env: dict[str, str] = {
		"PI_GATE_PROVIDERS_FILE": str(providers),
		"PI_GATE_AUTH_FILE": str(tmp_path / "none.json"),
		"PI_GATE_FORGES_FILE": str(forges),
		"PI_GATE_LOG": str(tmp_path / "events.jsonl"),
	}
	return Gate(Config.from_env(env))


def call(
	gate: Gate,
	method: str,
	host: str,
	path: str,
	body: bytes = b"",
	scheme: str = "https",
	**headers: str,
) -> http.HTTPFlow:
	"""
	This function sends a request through the gate's checks and returns the
	flow.
	"""
	req: http.Request = tutils.treq(
		host=host,
		port=443 if scheme == "https" else 80,
		scheme=scheme.encode(),
		path=path.encode(),
		content=body,
	)
	req.method = method
	req.headers["host"] = host
	for name, value in headers.items():
		req.headers[name.replace("_", "-")] = value
	flow: http.HTTPFlow = tflow.tflow(req=req)
	gate.check_request(flow)
	return flow


def blocked(flow: http.HTTPFlow) -> bool:
	"""
	This function tells whether the gate answered the flow with 403.
	"""
	return flow.response is not None and flow.response.status_code == 403


def test_file_is_checked() -> None:
	"""
	A forges file with a typo, a missing token or a repo that is not
	OWNER/NAME is refused, and so is a host that is configured twice.
	"""
	assert parse_forges(FORGES).find("CODE.home.") is not None
	assert parse_forges(FORGES).find("api.github.com") is not None
	for bad in (
		FORGES.replace("repos", "repo"),
		FORGES.replace('"jay/pi-docker"', '"jay"'),
		FORGES.replace(f'"{TOKEN}"', '""', 1),
		FORGES.replace('flavor = "gitea"', 'flavor = "svn"'),
		FORGES + FORGES,
		"x = 1",
		"[[forge",
	):
		with pytest.raises(ValueError):
			parse_forges(bad)


def test_owner_wildcard(gate: Gate) -> None:
	"""
	OWNER/* lists every repository of an owner, and nothing else: not another
	owner, not a bare *, not a wildcard in the owner.
	"""
	text: str = FORGES.replace('"jay/pi-docker"', '"jay/*"')
	forge = parse_forges(text).find("code.home")
	assert forge is not None
	assert forge.allows_repo("jay/anything")
	assert not forge.allows_repo("eve/anything")
	for bad in ('"*"', '"*/x"', '"jay/a*"', '"jay/*/x"'):
		with pytest.raises(ValueError):
			parse_forges(FORGES.replace('"jay/pi-docker"', bad))
	gate.forges.by_host["code.home"] = forge
	path: str = "/api/v1/repos/jay/other/pulls"
	assert gate_token(call(gate, "GET", "code.home", path))
	other: str = "/api/v1/repos/eve/other/pulls"
	assert not gate_token(call(gate, "GET", "code.home", other))


def gate_token(flow: http.HTTPFlow) -> bool:
	"""
	This function tells whether the gate put the Gitea token on a request.
	"""
	return flow.request.headers.get("authorization") == f"token {TOKEN}"


def test_forge_port(gate: Gate) -> None:
	"""
	A forge on its own port, such as Gitea on 3000, is reachable there and
	only there; other hosts and ports stay closed.
	"""
	text: str = FORGES.replace(
		'repos = ["jay/pi-docker"]',
		'repos = ["jay/pi-docker"]\nallow_http = true\nport = 3000',
	)
	forges = parse_forges(text)
	gate.forges.by_host["code.home"] = forges.find("code.home")
	assert gate.port_allowed("code.home", 3000)
	assert not gate.port_allowed("code.home", 3001)
	assert not gate.port_allowed("example.com", 3000)
	assert "GITEA_CLI_HOST=http://code.home:3000" in agent_env(forges)
	for bad in ("port = 0", "port = 70000", 'port = "3000"', "port = true"):
		with pytest.raises(ValueError):
			parse_forges(FORGES.replace("repos =", bad + "\nrepos =", 1))
	flow = call(
		gate,
		"GET",
		"code.home",
		"/api/v1/repos/jay/pi-docker/pulls",
		scheme="http",
	)
	flow.request.port = 3000
	gate.check_request(flow)
	assert flow.request.headers["authorization"] == f"token {TOKEN}"


def test_merge_needs_allow_merge() -> None:
	"""
	Merging a pull request is refused unless the forge sets allow_merge, in
	REST and in GraphQL. Nothing else gets wider with it.
	"""
	assert parse_forges(FORGES).find("code.home").allow_merge is False
	on = parse_forges(FORGES.replace("repos =", "allow_merge = true\nrepos =", 1))
	assert on.find("code.home").allow_merge is True
	base: str = "/api/v1/repos/jay/pi-docker/pulls/3/merge"
	assert not judge_api("gitea", "POST", base, b"{}").allowed
	assert judge_api("gitea", "POST", base, b"{}", True).allowed
	assert not judge_api("gitea", "PUT", base, b"{}", True).allowed
	assert judge_api("github", "PUT", "/repos/o/r/pulls/3/merge", b"{}", True).allowed
	assert not judge_api(
		"github", "POST", "/repos/o/r/pulls/3/merge", b"", True
	).allowed
	assert not judge_api(
		"gitea", "DELETE", "/api/v1/repos/jay/pi-docker", b"", True
	).allowed
	merge: bytes = mutation(
		"mutation { mergePullRequest(input: {}) { clientMutationId } }"
	)
	assert not judge_graphql(merge).allowed
	assert judge_graphql(merge, True).allowed
	delete: bytes = mutation(
		"mutation { deleteRepository(input: {}) { clientMutationId } }"
	)
	assert not judge_graphql(delete, True).allowed
	with pytest.raises(ValueError):
		parse_forges(FORGES.replace("repos =", 'allow_merge = "yes"\nrepos =', 1))


def test_delete_needs_allow_delete() -> None:
	"""
	Deleting a branch, by push or through the API, needs allow_delete and
	never works for protected branches, tags, repositories or other refs.
	"""
	assert parse_forges(FORGES).find("code.home").allow_delete is False
	text: str = FORGES.replace("repos =", "allow_delete = true\nrepos =", 1)
	assert parse_forges(text).find("code.home").allow_delete is True
	protected: frozenset[str] = frozenset({"main"})
	gone: bytes = push((OLD, ZERO, "refs/heads/feat/x"))
	assert not judge_push(gone, protected).allowed
	assert judge_push(gone, protected, True).allowed
	assert not judge_push(push((OLD, ZERO, "refs/heads/main")), protected, True).allowed
	assert not judge_push(push((OLD, ZERO, "refs/tags/v1")), protected, True).allowed
	gitea: str = "/api/v1/repos/jay/pi-docker"
	for flavor, branch, repo in (
		("gitea", gitea + "/branches/feat/x", gitea),
		("github", "/repos/o/r/git/refs/heads/feat/x", "/repos/o/r"),
	):
		assert not judge_api(flavor, "DELETE", branch, b"").allowed
		assert judge_api(flavor, "DELETE", branch, b"", False, True, protected).allowed
		main: str = branch.replace("feat/x", "main")
		assert not judge_api(
			flavor, "DELETE", main, b"", False, True, protected
		).allowed
		assert not judge_api(flavor, "DELETE", repo, b"", True, True, protected).allowed
	tag: str = "/repos/o/r/git/refs/tags/v1"
	assert not judge_api("github", "DELETE", tag, b"", False, True, protected).allowed
	with pytest.raises(ValueError):
		parse_forges(FORGES.replace("repos =", 'allow_delete = "yes"\nrepos =', 1))


def test_agent_gets_placeholders_only() -> None:
	"""
	The environment for the agent holds placeholders and the forge URL, never
	a token.
	"""
	lines: list[str] = agent_env(parse_forges(FORGES))
	assert f"GH_TOKEN={PLACEHOLDER}" in lines
	assert f"GITEA_TOKEN={PLACEHOLDER}" in lines
	assert "GITEA_CLI_HOST=https://code.home" in lines
	assert not any(TOKEN in line for line in lines)


def test_git_requests() -> None:
	"""
	Smart HTTP fetch and push requests pass; dumb HTTP, odd queries and
	encoded paths do not.
	"""
	assert git_repo("/Jay/Pi-Docker.git/info/refs?service=git-upload-pack") == (
		"jay/pi-docker"
	)
	assert judge_git("GET", "/o/r.git/info/refs?service=git-receive-pack").allowed
	assert judge_git("POST", "/o/r.git/git-upload-pack").allowed
	assert not judge_git("GET", "/o/r.git/info/refs").allowed
	assert not judge_git("GET", "/o/r.git/info/refs?service=x").allowed
	assert not judge_git("GET", "/o/r.git/git-upload-pack").allowed
	assert git_repo("/o/r/%2e%2e/x/info/refs") is None
	assert git_repo("/o/../r/info/refs") is None


def test_push_rules() -> None:
	"""
	A push may create or update a feature branch. Deletes, tags, protected
	branches and pushes the gate cannot read are refused.
	"""
	protected: frozenset[str] = frozenset({"main"})
	assert judge_push(push((ZERO, NEW, "refs/heads/feat/x")), protected).allowed
	assert judge_push(push((OLD, NEW, "refs/heads/feat/x")), protected).allowed
	assert not judge_push(push((OLD, NEW, "refs/heads/main")), protected).allowed
	assert not judge_push(push((OLD, ZERO, "refs/heads/feat/x")), protected).allowed
	assert not judge_push(push((ZERO, NEW, "refs/tags/v1")), protected).allowed
	assert not judge_push(push((ZERO, NEW, "refs/notes/x")), protected).allowed
	two: bytes = push((ZERO, NEW, "refs/heads/ok"), (OLD, NEW, "refs/heads/main"))
	assert not judge_push(two, protected).allowed
	for bad in (b"", b"0000", b"zzzz", b"0x10" + b"x" * 12, pkt("push-cert\0x")):
		assert not judge_push(bad, protected).allowed
	assert parse_push(push((ZERO, NEW, "refs/heads/a")))[0][2] == "refs/heads/a"


def test_rest_api() -> None:
	"""
	The agent may read a repository and write issues, pull requests and
	comments. It may not merge, delete, change settings or approve.
	"""
	gitea: str = "gitea"
	base: str = "/api/v1/repos/jay/pi-docker"
	assert api_repo(gitea, base + "/pulls") == "jay/pi-docker"
	assert judge_api(gitea, "GET", base + "/pulls?state=open", b"").allowed
	assert judge_api(gitea, "POST", base + "/pulls", b"{}").allowed
	assert judge_api(gitea, "POST", base + "/issues/3/comments", b"{}").allowed
	assert judge_api(gitea, "GET", "/api/v1/user", b"").allowed
	assert not judge_api(gitea, "POST", base + "/pulls/3/merge", b"{}").allowed
	assert not judge_api(gitea, "DELETE", base, b"").allowed
	assert not judge_api(gitea, "PATCH", base, b"{}").allowed
	assert not judge_api(gitea, "GET", base + "/actions/secrets", b"").allowed
	assert not judge_api(gitea, "POST", base + "/hooks", b"{}").allowed
	assert not judge_api(gitea, "POST", base + "/keys", b"{}").allowed
	review: str = base + "/pulls/3/reviews"
	assert judge_api(gitea, "POST", review, b'{"event":"COMMENT"}').allowed
	assert not judge_api(gitea, "POST", review, b'{"event":"approved"}').allowed
	assert not judge_api(gitea, "POST", review, b"[1]").allowed
	assert not judge_api("github", "PUT", "/repos/o/r/pulls/3/merge", b"").allowed


def mutation(text: str) -> bytes:
	"""
	This function returns a GraphQL request body.
	"""
	return json.dumps({"query": text, "variables": {}}).encode()


def test_graphql() -> None:
	"""
	Queries pass, a short list of mutations passes, and tricks do not.
	"""
	assert judge_graphql(mutation("query { viewer { login } }")).allowed
	create: str = (
		"mutation($i: CreatePullRequestInput!) { createPullRequest(input: $i) { id } }"
	)
	assert judge_graphql(mutation(create)).allowed
	deleting: str = (
		'mutation { deleteRepository(input: {repositoryId: "x"}) { clientMutationId } }'
	)
	assert not judge_graphql(mutation(deleting)).allowed
	aliased: str = (
		"mutation { a: createIssue(input: {}) { id } "
		"b: deleteRepository(input: {}) { id } }"
	)
	assert not judge_graphql(mutation(aliased)).allowed
	assert judge_graphql(
		mutation("mutation { a: createIssue(input: {}) { id } }")
	).allowed
	hidden: str = 'mutation { createIssue(input: {body: "mutation {"}) { id } }'
	assert judge_graphql(mutation(hidden)).allowed
	spread: str = (
		"mutation { ...F } "
		"fragment F on Mutation { deleteRepository(input: {}) { id } }"
	)
	assert not judge_graphql(mutation(spread)).allowed
	two: str = (
		"mutation { createIssue(input: {}) { id } } "
		"mutation { deleteRepository(input: {}) { id } }"
	)
	assert not judge_graphql(mutation(two)).allowed
	assert not judge_graphql(mutation("subscription { x }")).allowed
	assert not judge_graphql(b"[]").allowed
	assert not judge_graphql(b"not json").allowed


def test_token_replaces_placeholder(gate: Gate) -> None:
	"""
	The gate puts the token on an allowed request and removes what the agent
	sent: its placeholder and its cookies.
	"""
	flow = call(
		gate,
		"GET",
		"code.home",
		"/api/v1/repos/jay/pi-docker/pulls",
		authorization=f"token {PLACEHOLDER}",
		cookie="s=1",
	)
	assert not blocked(flow)
	assert flow.request.headers["authorization"] == f"token {TOKEN}"
	assert "cookie" not in flow.request.headers
	flow = call(gate, "GET", "api.github.com", "/repos/jay/site/issues")
	assert flow.request.headers["authorization"] == f"Bearer {TOKEN}gh"


def test_git_push_through_gate(gate: Gate) -> None:
	"""
	A push of a feature branch passes with the token, byte for byte; a push to
	main and a delete are blocked.
	"""
	path: str = "/jay/pi-docker.git/git-receive-pack"
	body: bytes = push((ZERO, NEW, "refs/heads/feat/x"))
	flow = call(gate, "POST", "code.home", path, body)
	assert not blocked(flow)
	expected: str = base64.b64encode(f"{TOKEN}:x-oauth-basic".encode()).decode()
	assert flow.request.headers["authorization"] == f"Basic {expected}"
	assert flow.request.content == body
	assert blocked(
		call(gate, "POST", "code.home", path, push((OLD, NEW, "refs/heads/main")))
	)
	assert blocked(
		call(gate, "POST", "code.home", path, push((OLD, ZERO, "refs/heads/x")))
	)


def test_other_repositories_are_plain_web(gate: Gate) -> None:
	"""
	Another repository on the forge host gets no token and the read-only
	rules of the web: it can be read, not written.
	"""
	read = call(
		gate,
		"GET",
		"github.com",
		"/torvalds/linux.git/info/refs?service=git-upload-pack",
		authorization="x",
	)
	assert not blocked(read)
	assert read.request.headers["authorization"] == "x"
	write = call(
		gate,
		"POST",
		"github.com",
		"/torvalds/linux.git/git-receive-pack",
		push((ZERO, NEW, "refs/heads/x")),
	)
	assert blocked(write)
	assert blocked(
		call(gate, "POST", "api.github.com", "/repos/torvalds/linux/issues", b"{}")
	)


def test_plain_http_and_upgrades_are_refused(gate: Gate) -> None:
	"""
	The token never travels over plain HTTP unless the forge says so, and a
	forge request cannot become a WebSocket.
	"""
	path: str = "/api/v1/repos/jay/pi-docker/pulls"
	plain = call(gate, "GET", "code.home", path, scheme="http")
	assert "authorization" not in plain.request.headers
	assert blocked(call(gate, "GET", "code.home", path, upgrade="websocket"))


def test_pull_request_text_is_masked(gate: Gate) -> None:
	"""
	A secret in a pull request body is masked like on any other host.
	"""
	secret: str = "sk-proj-" + "Zx9_" * 12
	flow = call(
		gate,
		"POST",
		"code.home",
		"/api/v1/repos/jay/pi-docker/pulls",
		json.dumps({"title": "t", "body": secret}).encode(),
	)
	assert not blocked(flow)
	assert secret not in flow.request.get_text()
