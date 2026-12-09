#!/usr/bin/env -S uv run

"""
What the agent may do on a code forge (GitHub or Gitea): which git requests,
which API calls and which pushes. Pure logic without mitmproxy. Everything
that is not listed is refused.
"""

import json
import re
from dataclasses import dataclass

# The object name of a deleted ref
ZERO_ID: re.Pattern[str] = re.compile(r"^0+$")
PKT_LENGTH: re.Pattern[bytes] = re.compile(rb"^[0-9a-f]{4}$")
OBJECT_ID: re.Pattern[str] = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

# Smart HTTP git: /OWNER/REPO(.git)/info/refs, /git-upload-pack, /git-receive-pack
GIT_PATH: re.Pattern[str] = re.compile(
	r"^/(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?"
	r"/(?P<tail>info/refs|git-upload-pack|git-receive-pack)$"
)

# A repository inside the API: /repos/OWNER/REPO/...
API_REPO: re.Pattern[str] = re.compile(
	r"^/repos/(?P<repo>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?P<tail>/.*)?$"
)

# API paths below a repository that hold or may leak secrets, even to read
SECRET_TAIL: re.Pattern[str] = re.compile(r"/(?:secrets|hooks|keys)(?:/|$)")

# API calls that do not belong to one repository, and may be read
GLOBAL_READS: dict[str, frozenset[str]] = {
	"github": frozenset({"/user", "/rate_limit"}),
	"gitea": frozenset({"/user", "/version", "/settings/api", "/repos/search"}),
}

# Writes the agent may do in a repository: issues, pull requests, comments.
# Merging, deleting, settings, hooks, keys and secrets are not here.
WRITES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
	(method, re.compile(pattern))
	for method, pattern in (
		("POST", r"^/issues$"),
		("PATCH", r"^/issues/\d+$"),
		("POST", r"^/issues/\d+/comments$"),
		("PATCH", r"^/issues/comments/\d+$"),
		("POST", r"^/issues/\d+/labels$"),
		("POST", r"^/pulls$"),
		("PATCH", r"^/pulls/\d+$"),
		("POST", r"^/pulls/\d+/comments$"),
		("POST", r"^/pulls/\d+/reviews$"),
	)
)

# Merging a pull request, only when the forge allows it: Gitea takes POST,
# GitHub PUT
MERGE_METHODS: dict[str, str] = {"gitea": "POST", "github": "PUT"}
MERGE_PATH: re.Pattern[str] = re.compile(r"^/pulls/\d+/merge$")
MERGE_MUTATIONS: frozenset[str] = frozenset(
	{"mergePullRequest", "enablePullRequestAutoMerge"}
)

# Deleting a branch through the API, only when the forge allows it. The
# branch name may hold slashes.
BRANCH_PATHS: dict[str, re.Pattern[str]] = {
	"gitea": re.compile(r"^/branches/(?P<name>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)$"),
	"github": re.compile(
		r"^/git/refs/heads/(?P<name>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)$"
	),
}

# Review events that approve: a bot must not approve its own pull request
APPROVALS: frozenset[str] = frozenset({"APPROVE", "APPROVED"})

# GitHub GraphQL mutations the agent may send. Queries are always fine.
GRAPHQL_MUTATIONS: frozenset[str] = frozenset(
	{
		"createPullRequest",
		"updatePullRequest",
		"convertPullRequestToDraft",
		"markPullRequestReadyForReview",
		"createIssue",
		"updateIssue",
		"addComment",
	}
)


@dataclass(frozen=True)
class Verdict:
	"""
	This class is the decision on one request: allowed, or refused with a
	reason the agent can pass on.
	"""

	allowed: bool
	reason: str = ""


ALLOWED: Verdict = Verdict(True)


def refuse(reason: str) -> Verdict:
	"""
	This function returns a refusal with a reason.
	"""
	return Verdict(False, reason)


def clean_path(path: str) -> bool:
	"""
	This function tells whether a path is plain: no encoding, no dot
	segments and no empty segments, so a rule cannot be walked around.
	"""
	segments: list[str] = path.split("/")[1:]
	return (
		path.startswith("/")
		and "%" not in path
		and "\\" not in path
		and all(s not in ("", ".", "..") for s in segments)
	)


def split_target(target: str) -> tuple[str, str]:
	"""
	This function splits a request target into its path and its query.
	"""
	path, _, query = target.partition("?")
	return path, query


def git_repo(target: str) -> str | None:
	"""
	This function returns the lower-case OWNER/REPO a git request names, or
	None when the target is not a smart HTTP git request.
	"""
	path, _ = split_target(target)
	found: re.Match[str] | None = GIT_PATH.match(path)
	if found is None or not clean_path(path):
		return None
	return found.group("repo").lower()


def judge_git(method: str, target: str) -> Verdict:
	"""
	This function judges a smart HTTP git request: fetching, and pushing's two
	requests. Whether a push is fine is judged by judge_push.
	"""
	# Find the kind of request
	path, query = split_target(target)
	found: re.Match[str] | None = GIT_PATH.match(path)
	if found is None:
		return refuse("only smart HTTP git requests are allowed")
	tail: str = found.group("tail")

	# Discovery names its service in the query, nothing else
	if tail == "info/refs":
		services: tuple[str, ...] = (
			"service=git-upload-pack",
			"service=git-receive-pack",
		)
		if method != "GET" or query not in services:
			return refuse("git discovery needs GET and one known service")
		return ALLOWED

	# Fetching and pushing are POSTs without a query
	if method != "POST" or query:
		return refuse(f"{tail} needs POST without a query")
	return ALLOWED


def parse_push(body: bytes) -> list[tuple[str, str, str]]:
	"""
	This function reads the commands of a git push: the pkt-lines before the
	first flush, as (old, new, ref). It raises ValueError for anything it
	does not understand, so a push it cannot read is refused.
	"""
	# Read pkt-lines until the flush that ends the commands
	commands: list[tuple[str, str, str]] = []
	offset: int = 0
	while True:
		head: bytes = body[offset : offset + 4]
		if len(head) < 4:
			raise ValueError("the push ends before its commands do")
		if not PKT_LENGTH.match(head):
			raise ValueError("the push has a broken command line")
		length: int = int(head, 16)
		if length == 0:
			break
		if length < 5 or offset + length > len(body):
			raise ValueError("the push has a broken command line")
		line: str = body[offset + 4 : offset + length].decode("utf-8")
		offset += length

		# Skip shallow lines; signed pushes carry a certificate and are refused
		line = line.split("\0", 1)[0].rstrip("\n")
		if line.startswith("shallow "):
			continue
		fields: list[str] = line.split(" ")
		if len(fields) != 3 or not all(OBJECT_ID.match(f) for f in fields[:2]):
			raise ValueError("the push has a command line it cannot read")
		commands.append((fields[0], fields[1], fields[2]))
	if not commands:
		raise ValueError("the push has no commands")
	return commands


def judge_push(
	body: bytes, protected: frozenset[str], allow_delete: bool = False
) -> Verdict:
	"""
	This function judges a push: it may create or update branches, and with
	allow_delete delete them, but not touch tags or other refs, and not write
	to or delete a protected branch. Pushes it cannot read are refused. A
	force push cannot be seen here; the forge's branch protection stops it.
	"""
	try:
		commands: list[tuple[str, str, str]] = parse_push(body)
	except ValueError as error:
		return refuse(str(error))
	for _, new, ref in commands:
		if ZERO_ID.match(new) and not allow_delete:
			return refuse(f"deleting {ref} is not allowed")
		if not ref.startswith("refs/heads/"):
			return refuse(f"{ref} is not a branch; only branches may be pushed")
		branch: str = ref.removeprefix("refs/heads/")
		if branch in protected:
			return refuse(f"{branch} is protected; push a feature branch")
	return ALLOWED


def api_prefix(flavor: str) -> str:
	"""
	This function returns the start of the API paths of a flavor.
	"""
	return "/api/v1" if flavor == "gitea" else ""


def api_repo(flavor: str, target: str) -> str | None:
	"""
	This function returns the lower-case OWNER/REPO an API request names, or
	None when it names no repository.
	"""
	path, _ = split_target(target)
	prefix: str = api_prefix(flavor)
	if not path.startswith(prefix + "/repos/") or not clean_path(path):
		return None
	found: re.Match[str] | None = API_REPO.match(path.removeprefix(prefix))
	return found.group("repo").lower() if found else None


def review_approves(body: bytes) -> bool:
	"""
	This function tells whether a review body approves, or cannot be read.
	"""
	try:
		data: object = json.loads(body or b"{}")
	except ValueError:
		return True
	if not isinstance(data, dict):
		return True
	return str(data.get("event", "")).upper() in APPROVALS


def judge_api(
	flavor: str,
	method: str,
	target: str,
	body: bytes,
	allow_merge: bool = False,
	allow_delete: bool = False,
	protected: frozenset[str] = frozenset(),
) -> Verdict:
	"""
	This function judges a REST call about a repository the agent may use:
	reading, and writing issues, pull requests and comments. Merging a pull
	request needs allow_merge, deleting a branch that is not protected needs
	allow_delete.
	"""
	# Look at the path below the repository
	path, _ = split_target(target)
	prefix: str = api_prefix(flavor)
	rest: str = path.removeprefix(prefix)
	found: re.Match[str] | None = API_REPO.match(rest)
	if found is None:
		if method == "GET" and rest in GLOBAL_READS[flavor]:
			return ALLOWED
		return refuse(f"{method} {rest[:60]} is not an allowed API call")
	tail: str = found.group("tail") or ""

	# Reading is fine, except for what holds secrets
	if method in ("GET", "HEAD"):
		if SECRET_TAIL.search(tail):
			return refuse("secrets, hooks and keys cannot be read")
		return ALLOWED

	# Writing is limited to issues, pull requests and comments
	if allow_merge and method == MERGE_METHODS[flavor] and MERGE_PATH.match(tail):
		return ALLOWED
	if allow_delete and method == "DELETE":
		named: re.Match[str] | None = BRANCH_PATHS[flavor].match(tail)
		if named and named.group("name") not in protected:
			return ALLOWED
	if not any(m == method and p.match(tail) for m, p in WRITES):
		return refuse(f"{method} {tail[:60]} is not an allowed change")
	if tail.endswith("/reviews") and review_approves(body):
		return refuse("approving a pull request is for you, not for the agent")
	return ALLOWED


def blank_literals(query: str) -> str:
	"""
	This function replaces the strings and comments of a GraphQL document
	with spaces, so their text cannot pose as syntax.
	"""
	query = re.sub(r'"""(?:.|\n)*?"""', " ", query)
	query = re.sub(r'"(?:\\.|[^"\\\n])*"', " ", query)
	return re.sub(r"#[^\n]*", " ", query)


def root_fields(document: str) -> list[str]:
	"""
	This function returns the root fields of a document with one mutation. It
	raises ValueError when the document is anything else, such as a fragment,
	a second operation or a spread.
	"""
	# One operation: it starts with "mutation" and has one top-level block
	text: str = blank_literals(document).strip()
	tokens: list[str] = re.findall(r"\.\.\.|[A-Za-z_]\w*|[{}():@$]", text)
	if not tokens or tokens[0] != "mutation" or "..." in tokens:
		raise ValueError("not a single plain mutation")

	# Walk the tokens and collect the names at the first level of the block
	fields: list[str] = []
	depth: int = 0
	parens: int = 0
	blocks: int = 0
	for index, token in enumerate(tokens):
		if token == "{":
			depth += 1
			blocks += depth == 1
		elif token == "}":
			depth -= 1
		elif token == "(":
			parens += 1
		elif token == ")":
			parens -= 1
		elif depth == 1 and parens == 0 and re.match(r"[A-Za-z_]", token):
			after: str = tokens[index + 1] if index + 1 < len(tokens) else ""
			before: str = tokens[index - 1]
			if after != ":" and before != "@":
				fields.append(token)
	if blocks != 1 or depth != 0:
		raise ValueError("not a single plain mutation")
	return fields


def judge_graphql(body: bytes, allow_merge: bool = False) -> Verdict:
	"""
	This function judges a GitHub GraphQL request: queries pass, mutations
	only from a short list (with merging when allow_merge), and every root
	field must be on it. GraphQL names
	a repository by id, so this does not limit the repository; the token does.
	"""
	# Read the document
	try:
		data: object = json.loads(body)
	except ValueError:
		return refuse("the GraphQL body is not JSON")
	if not isinstance(data, dict) or not isinstance(data.get("query"), str):
		return refuse("the GraphQL body has no single query")
	query: str = data["query"]

	# Queries only read; subscriptions are not allowed
	stripped: str = blank_literals(query)
	if re.search(r"\bsubscription\b", stripped):
		return refuse("GraphQL subscriptions are not allowed")
	if not re.search(r"\bmutation\b", stripped):
		return ALLOWED

	# Mutations: every root field must be on the list
	try:
		fields: list[str] = root_fields(query)
	except ValueError as error:
		return refuse(str(error))
	if not fields:
		return refuse("the mutation has no fields")
	permitted: frozenset[str] = GRAPHQL_MUTATIONS
	if allow_merge:
		permitted = permitted | MERGE_MUTATIONS
	for field in fields:
		if field not in permitted:
			return refuse(f"the GraphQL mutation {field} is not allowed")
	return ALLOWED
