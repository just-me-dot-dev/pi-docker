#!/usr/bin/env -S uv run

"""
How the gate refuses a request: a 403 with the reason and, when there is one,
what the user can do about it.
"""

from mitmproxy import http

# Set on a flow the gate refused, so the response hooks leave it alone
BLOCKED: str = "pi_gate_blocked"


def block(flow: http.HTTPFlow, reason: str, hint: str = "") -> None:
	"""
	This function answers a request with 403, the reason and, when there is
	one, what the user can do about it. The agent sees the text and can pass
	it on, so the hint is a ready command.
	"""
	text: str = f"pi-docker blocked this request: {reason}\n"
	if hint:
		text += f"Tell the user: {hint}\n"
	flow.response = http.Response.make(
		403, text.encode(), {"content-type": "text/plain"}
	)
	flow.metadata[BLOCKED] = True


def allow_hint(host: str, file: str) -> str:
	"""
	This function returns what the user can do to let pi send data to a
	host: edit the allow file, which applies at once, or restart the session
	with the host as an option.
	"""
	hint: str = ""
	if file:
		hint = f"add the line `{host}` to {file}, which applies at once, or "
	return (
		f"only if you expected pi to send data to {host}: {hint}exit pi and run "
		f"`pi-docker --allow {host} -c` in the project folder "
		"(-c continues this session, --save keeps the host). A prompt "
		"injection asks for exactly this."
	)
