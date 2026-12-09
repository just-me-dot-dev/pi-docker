#!/usr/bin/env -S uv run

"""
The forge check: the agent may fetch and push branches of the repositories
you listed, and work with their issues and pull requests, and nothing else.
The gate adds the token; the agent only has a placeholder.
"""

import base64

from mitmproxy import http

from pi_gate.checks.block import block
from pi_gate.detect.forge_rules import (
	Verdict,
	api_repo,
	git_repo,
	judge_api,
	judge_git,
	judge_graphql,
	judge_push,
)
from pi_gate.eventlog import EventLog
from pi_gate.forges import Forge, Forges

# What check returns
PASSED: str = "passed"
BLOCKED: str = "blocked"
OTHER: str = "other"

# Tells the agent what to do when a forge refuses something
HINT: str = (
	"if pi should do this, do it yourself on the host. The sandbox gives pi "
	"only what the forges file allows."
)


def git_authorization(token: str) -> str:
	"""
	This function returns the Authorization header for git over HTTPS: the
	token as user name, which both GitHub and Gitea accept.
	"""
	return "Basic " + base64.b64encode(f"{token}:x-oauth-basic".encode()).decode()


def api_authorization(forge: Forge) -> str:
	"""
	This function returns the Authorization header for the API of a forge.
	"""
	scheme: str = "Bearer" if forge.flavor == "github" else "token"
	return f"{scheme} {forge.token}"


class ForgeCheck:
	"""
	This class judges requests to forge hosts, adds the token to those it
	allows and leaves requests for other repositories to the web rules.
	"""

	def __init__(self, forges: Forges, log: EventLog) -> None:
		"""
		Initialize ForgeCheck.
		"""
		self.forges: Forges = forges
		self.log: EventLog = log

	def check(self, flow: http.HTTPFlow) -> str:
		"""
		This method judges a request to a forge host. It returns PASSED when
		the request may go on with the token added, BLOCKED when it blocked the
		flow, and OTHER when the request is not about a configured repository,
		so the web rules decide on it.
		"""
		# Find the forge and what the request is about
		request: http.Request = flow.request
		forge: Forge | None = self.forges.find(request.host)
		if forge is None or request.port != forge.port:
			return OTHER
		target: str = request.path
		is_api: bool = forge.is_api(request.host.lower()) or (
			forge.flavor == "gitea" and target.startswith("/api/v1/")
		)
		repo: str | None = (
			api_repo(forge.flavor, target) if is_api else git_repo(target)
		)
		global_call: bool = is_api and self.is_global_call(forge, request)
		if (repo is None or not forge.allows_repo(repo)) and not global_call:
			return OTHER

		# Judge the request and refuse what the rules do not allow
		if request.scheme != "https" and not forge.allow_http:
			return self.refuse(flow, "the forge must be reached over HTTPS")
		if request.headers.get("upgrade") or request.trailers is not None:
			return self.refuse(flow, "upgrades and trailers are not allowed")
		verdict: Verdict = (
			self.judge_api_call(forge, request)
			if is_api
			else self.judge_git_call(forge, request)
		)
		if not verdict.allowed:
			return self.refuse(flow, verdict.reason)

		# Replace whatever credentials the agent sent with the token
		request.headers.pop("cookie", None)
		request.headers["authorization"] = (
			api_authorization(forge) if is_api else git_authorization(forge.token)
		)
		self.log.write(
			"allowed",
			host=request.host,
			method=request.method,
			path=request.path[:80],
			kind="forge",
		)
		return PASSED

	def is_global_call(self, forge: Forge, request: http.Request) -> bool:
		"""
		This method tells whether a request is an API call that belongs to no
		repository but is on the short list, such as the current user or
		GitHub's GraphQL endpoint.
		"""
		path: str = request.path.split("?", 1)[0]
		if forge.flavor == "github":
			return path in ("/user", "/rate_limit", "/graphql")
		return path.removeprefix("/api/v1") in (
			"/user",
			"/version",
			"/settings/api",
			"/repos/search",
		)

	def judge_api_call(self, forge: Forge, request: http.Request) -> Verdict:
		"""
		This method judges an API request, GraphQL included.
		"""
		body: bytes = request.get_content(strict=True) or b""
		method: str = request.method.upper()
		if forge.flavor == "github" and request.path.split("?", 1)[0] == "/graphql":
			if method != "POST":
				return Verdict(False, "GraphQL needs POST")
			return judge_graphql(body, forge.allow_merge)
		return judge_api(
			forge.flavor,
			method,
			request.path,
			body,
			forge.allow_merge,
			forge.allow_delete,
			forge.protected,
		)

	def judge_git_call(self, forge: Forge, request: http.Request) -> Verdict:
		"""
		This method judges a git request; a push is read to the end.
		"""
		method: str = request.method.upper()
		verdict: Verdict = judge_git(method, request.path)
		if not verdict.allowed or not request.path.endswith("/git-receive-pack"):
			return verdict
		return judge_push(
			request.get_content(strict=True) or b"", forge.protected, forge.allow_delete
		)

	def refuse(self, flow: http.HTTPFlow, reason: str) -> str:
		"""
		This method blocks a flow with a reason and logs it.
		"""
		self.log.write(
			"blocked",
			host=flow.request.host,
			method=flow.request.method,
			reason="forge",
			detail=reason[:120],
		)
		block(flow, f"{reason}.", HINT)
		return BLOCKED
