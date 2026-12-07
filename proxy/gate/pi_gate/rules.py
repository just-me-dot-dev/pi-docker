#!/usr/bin/env -S uv run

"""
Web rules of level 3: which hosts and paths pi may reach without asking.
"""

from dataclasses import dataclass
from pathlib import Path

# Methods a rule without a method allows: reading, nothing else
READ_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})

# Rule file format, also written at the top of new files
HEADER: str = """\
# pi-docker web rules. One rule per line:
#   example.com                 GET and HEAD on every path
#   docs.python.org/3/*         GET and HEAD below /3/
#   *.example.com               every subdomain
#   POST api.example.com/v1/*   only this method
#   * api.example.com           every method
#   !pastebin.com               never, not even after asking
"""


@dataclass(frozen=True)
class Rule:
	"""
	This class describes one rule: a host pattern, an optional path pattern,
	the methods it allows and whether it denies instead.
	"""

	host: str
	path: str | None
	methods: frozenset[str] | None
	deny: bool

	def matches_target(self, host: str, path: str) -> bool:
		"""
		This method tells whether the rule covers a host and a path.
		"""
		# Match the host, with *. for every subdomain
		host = host.lower().rstrip(".")
		if self.host.startswith("*."):
			if not host.endswith(self.host[1:]):
				return False
		elif host != self.host:
			return False

		# Match the path: a trailing * is a prefix, otherwise it is exact
		if self.path is None:
			return True
		path = path.split("?", 1)[0]
		if self.path.endswith("*"):
			return path.startswith(self.path[:-1])
		return path == self.path

	def allows_method(self, method: str) -> bool:
		"""
		This method tells whether the rule allows a method.
		"""
		if self.methods is None:
			return method.upper() in READ_METHODS
		return "*" in self.methods or method.upper() in self.methods


def parse_rule(line: str) -> Rule | None:
	"""
	This function parses one line of a rule file. Comments, empty and broken
	lines return None.
	"""
	# Strip comments and split an optional method from the target
	fields: list[str] = line.split("#", 1)[0].split()
	if not fields or len(fields) > 2:
		return None
	methods: frozenset[str] | None = None
	if len(fields) == 2:
		methods = frozenset(fields[0].upper().split(","))
	target: str = fields[-1]

	# A leading ! denies
	deny: bool = target.startswith("!")
	target = target.lstrip("!")

	# Split host and path
	host, slash, path = target.partition("/")
	if not host:
		return None
	return Rule(host.lower(), "/" + path if slash else None, methods, deny)


def parse_rules(text: str) -> list[Rule]:
	"""
	This function parses a whole rule file.
	"""
	rules: list[Rule | None] = [parse_rule(line) for line in text.splitlines()]
	return [rule for rule in rules if rule is not None]


class RuleBook:
	"""
	This class holds the rules of the global file and the project file. It
	reads a file again when it changed, so approvals apply at once.
	"""

	def __init__(self, files: list[Path]) -> None:
		"""
		Initialize RuleBook with the rule files, missing ones included.
		"""
		self.files: list[Path] = files
		self.cache: dict[Path, tuple[float, list[Rule]]] = {}

	def rules(self) -> list[Rule]:
		"""
		This method returns the rules of every file, read again if changed.
		"""
		found: list[Rule] = []
		for file in self.files:
			try:
				stamp: float = file.stat().st_mtime
			except OSError:
				continue
			if file not in self.cache or self.cache[file][0] != stamp:
				self.cache[file] = (stamp, parse_rules(file.read_text()))
			found += self.cache[file][1]
		return found

	def decide(self, method: str, host: str, path: str) -> str | None:
		"""
		This method returns "deny", "allow" or None when no rule applies.
		Deny rules win over allow rules.
		"""
		rules: list[Rule] = [r for r in self.rules() if r.matches_target(host, path)]
		if any(rule.deny for rule in rules):
			return "deny"
		if any(rule.allows_method(method) for rule in rules):
			return "allow"
		return None


def rule_for(choice: str, method: str, host: str, path: str) -> str | None:
	"""
	This function returns the rule line an approval choice adds: "path" for
	the directory of the request, "domain" for the host, "block" to deny the
	host. Other choices add no rule.
	"""
	# Name the method unless it only reads
	prefix: str = "" if method.upper() in READ_METHODS else f"{method.upper()} "
	directory: str = path.split("?", 1)[0].rsplit("/", 1)[0] + "/"
	if choice == "path":
		return f"{prefix}{host}{directory}*"
	if choice == "domain":
		return f"{prefix}{host}"
	if choice == "block":
		return f"!{host}"
	return None


def append_rule(file: Path, rule: str) -> None:
	"""
	This function appends a rule to a rule file and creates the file with an
	explaining header when it does not exist.
	"""
	file.parent.mkdir(parents=True, exist_ok=True)
	if not file.exists():
		file.write_text(HEADER)
	with file.open("a") as handle:
		handle.write(rule + "\n")
