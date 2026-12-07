#!/usr/bin/env -S uv run

"""
`pi-docker --approve`: the terminal where you answer the proxies of all
running sessions and watch their decisions live. It runs in its own
container without a network and sees only the approval folders, the rule
files and the logs.
"""

import json
import os
import select
import sys
import termios
import time
import tty
from dataclasses import dataclass, field
from pathlib import Path

from pi_gate.rules import HEADER, append_rule, rule_for

# Where the wrapper mounts the session folders, the rules and the logs
SESSIONS: Path = Path(os.environ.get("PI_APPROVE_SESSIONS", "/run/pi-docker"))
RULES: Path = Path(os.environ.get("PI_APPROVE_RULES", "/etc/pi-gate/rules"))
LOGS: Path = Path(os.environ.get("PI_APPROVE_LOGS", "/var/log/pi-gate"))

# How often the loop runs, in seconds
TICK: float = 0.25

# Keys per question type and what they answer
WEB_KEYS: dict[str, str] = {
	"o": "once",
	"p": "path",
	"d": "domain",
	"n": "deny",
	"b": "block",
}
GUARD_KEYS: dict[str, str] = {"a": "allow", "n": "deny"}

# Colours of the log actions
COLOURS: dict[str, str] = {
	"allowed": "32",
	"masked": "33",
	"blocked": "31",
	"flagged": "35",
	"asked": "36",
	"scanned": "2",
	"learned": "2",
	"start": "1",
}


def colour(code: str, text: str) -> str:
	"""
	This function wraps text in an ANSI colour code.
	"""
	return f"\033[{code}m{text}\033[0m"


def format_event(record: dict[str, object]) -> str:
	"""
	This function turns one log record into a short line.
	"""
	# Pick the time, the action and the most telling fields
	stamp: str = str(record.get("time", ""))[11:19]
	action: str = str(record.get("action", ""))
	target: str = str(record.get("url") or record.get("host") or "")
	method: str = str(record.get("method", ""))
	path: str = str(record.get("path", "")) if not record.get("url") else ""
	skip: set[str] = {"time", "action", "url", "host", "method", "path", "kind"}
	rest: str = " ".join(f"{k}={v}" for k, v in record.items() if k not in skip)
	line: str = f"{stamp}  {colour(COLOURS.get(action, '0'), f'{action:<8}')} "
	return line + f"{method} {target}{path}  {colour('2', rest)}".strip()


@dataclass
class LogTail:
	"""
	This class follows the decision logs of the running sessions.
	"""

	offsets: dict[Path, int] = field(default_factory=dict)

	def new_lines(self, sessions: list[str]) -> list[str]:
		"""
		This method returns the formatted lines written since the last call.
		"""
		lines: list[str] = []
		for file in sorted(LOGS.glob("*.jsonl")):
			if not any(file.stem.endswith(session) for session in sessions):
				continue
			with file.open() as handle:
				handle.seek(self.offsets.get(file, 0))
				for raw in handle:
					try:
						lines.append(format_event(json.loads(raw)))
					except ValueError:
						continue
				self.offsets[file] = handle.tell()
		return lines


def active_sessions() -> list[Path]:
	"""
	This function returns the approval folders of the running sessions.
	"""
	return sorted(p for p in SESSIONS.glob("*/approvals") if p.is_dir())


def heartbeat(folders: list[Path]) -> None:
	"""
	This function tells every proxy that an approver is running.
	"""
	for folder in folders:
		(folder / "approver").touch()


def pending(folders: list[Path]) -> list[tuple[Path, dict[str, object]]]:
	"""
	This function returns the open questions of all sessions, oldest first.
	"""
	found: list[tuple[Path, dict[str, object]]] = []
	for folder in folders:
		for file in (folder / "pending").glob("*.json"):
			if (folder / "answers" / file.stem).exists():
				continue
			try:
				found.append((folder, json.loads(file.read_text())))
			except (OSError, ValueError):
				continue
	return sorted(found, key=lambda item: float(item[1].get("time", 0)))


def describe(question: dict[str, object]) -> list[str]:
	"""
	This function returns the lines that show a question and its keys.
	"""
	project: str = str(question.get("project", ""))
	if question.get("type") == "guard":
		hidden: int = int(question.get("hidden", 0))
		note: str = f", {hidden} hidden characters" if hidden else ""
		return [
			colour("35;1", "pi-guard flagged a page")
			+ f"  score {question['score']}{note}",
			f"  {question['url']}",
			colour("2", f"  \u201c{question.get('excerpt', '')}\u201d"),
			f"  project {project}",
			"  [a] let it through once   [n] block it",
		]

	# A web request: offer the path, the host or once
	host: str = str(question["host"])
	method: str = str(question["method"])
	path: str = str(question["path"])
	directory: str = rule_for("path", method, host, path) or ""
	return [
		colour("36;1", "pi wants to reach the web"),
		f"  {method} {question.get('scheme', 'https')}://{host}{path}",
		f"  project {project}",
		f"  [o] once   [p] {directory}   [d] {rule_for('domain', method, host, path)}",
		f"  [n] no     [b] block {host}",
	]


def answer(folder: Path, question: dict[str, object], choice: str) -> None:
	"""
	This function writes the answer and, for lasting choices, the rule.
	"""
	# A question that timed out meanwhile needs no answer
	if not (folder / "pending" / f"{question['id']}.json").exists():
		return

	# Add the rule to the project's rule file
	if question.get("type") == "web":
		rule: str | None = rule_for(
			choice,
			str(question["method"]),
			str(question["host"]),
			str(question["path"]),
		)
		target: str = str(question.get("project_rules") or "allow.txt")
		if rule is not None:
			append_rule(RULES / target, rule)

	# Hand the answer to the proxy
	(folder / "answers" / str(question["id"])).write_text(choice)


def read_key(timeout: float) -> str | None:
	"""
	This function returns one pressed key, or None after the timeout.
	"""
	ready, _, _ = select.select([sys.stdin], [], [], timeout)
	return sys.stdin.read(1).lower() if ready else None


def run() -> None:
	"""
	This function runs the approver until Ctrl-C.
	"""
	# Create the global rule file, so you find it
	global_rules: Path = RULES / "allow.txt"
	if not global_rules.exists():
		global_rules.parent.mkdir(parents=True, exist_ok=True)
		global_rules.write_text(HEADER)
	print(colour("1", "pi-docker approver") + "  answering every pi-docker session")
	print(colour("2", f"rules: {RULES}  (Ctrl-C to stop)\n"))

	# Keep the proxies informed, show their decisions and ask your questions
	tail: LogTail = LogTail()
	shown: str | None = None
	while True:
		folders: list[Path] = active_sessions()
		heartbeat(folders)
		for line in tail.new_lines([f.parent.name for f in folders]):
			print(line)
		questions = pending(folders)
		if not questions:
			shown = None
			time.sleep(TICK)
			continue

		# Show the oldest question once and wait for a valid key
		folder, question = questions[0]
		if shown != question["id"]:
			print()
			print("\n".join(describe(question)))
			shown = str(question["id"])
		keys: dict[str, str] = (
			GUARD_KEYS if question.get("type") == "guard" else WEB_KEYS
		)
		key: str | None = read_key(TICK)
		if key in keys:
			answer(folder, question, keys[key])
			print(colour("2", f"  \u2192 {keys[key]}\n"))
			shown = None


def main() -> None:
	"""
	This function runs the approver with the terminal in cbreak mode.
	"""
	settings = termios.tcgetattr(sys.stdin)
	try:
		tty.setcbreak(sys.stdin)
		run()
	except KeyboardInterrupt:
		print()
	finally:
		termios.tcsetattr(sys.stdin, termios.TCSADRAIN, settings)


if __name__ == "__main__":
	main()
