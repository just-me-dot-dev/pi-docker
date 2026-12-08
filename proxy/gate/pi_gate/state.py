#!/usr/bin/env -S uv run

"""
The state review. pi-docker's state folder is shared by every project, so an
agent could plant code, instructions or settings there that a later session
of another project loads, or a login that the proxy would trust. This module
compares the state folder with the state you last accepted. The wrapper runs
it without a network as `python -m pi_gate.state COMMAND`.
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from pi_gate.credentials import collect_strings

# Settings that only change how pi looks and which model it uses. Every other
# key, including ones a later pi adds, is reviewed.
HARMLESS_SETTINGS: frozenset[str] = frozenset(
	{
		"autocompleteMaxVisible",
		"cacheWarming",
		"collapseChangelog",
		"compaction",
		"defaultModel",
		"defaultProvider",
		"defaultThinkingLevel",
		"deviceId",
		"doubleEscapeAction",
		"editorPaddingX",
		"enabledModels",
		"extensionChangelogVersions",
		"followUpMode",
		"fullscreenCopyOnSelect",
		"fullscreenExitOutput",
		"fullscreenScrollbar",
		"fullscreenWheelScrollLines",
		"hideThinkingBlock",
		"httpIdleTimeoutMs",
		"images",
		"lastChangelogVersion",
		"modelThinkingLevels",
		"notices",
		"outputPad",
		"quietStartup",
		"retry",
		"showHardwareCursor",
		"steeringMode",
		"terminal",
		"theme",
		"trackingId",
		"transport",
		"treeFilterMode",
		"tuiMode",
		"warnings",
	}
)

# Files and folders of the agent folder that pi loads as instructions, code
# or configuration
REVIEWED_FILES: tuple[str, ...] = (
	"AGENTS.md",
	"SYSTEM.md",
	"APPEND_SYSTEM.md",
	"models.json",
	"keybindings.json",
	"trust.json",
)
REVIEWED_DIRS: tuple[str, ...] = (
	"extensions",
	"skills",
	"prompts",
	"themes",
	"npm",
	"git",
	"tools",
	"bin",
)

# Files of the store
BASELINE: str = "baseline.json"
KNOWN: str = "credentials.sha256"
REJECTED: str = "rejected.sha256"


@dataclass(frozen=True)
class Change:
	"""
	This class describes one difference to the accepted state: what changed
	and why it matters.
	"""

	item: str
	reason: str


def credential_hash(value: str) -> str:
	"""
	This function returns the hash under which a credential is remembered.
	The store never holds the credential itself.
	"""
	return hashlib.sha256(value.encode()).hexdigest()


def read_known(path: Path) -> set[str]:
	"""
	This function returns the hashes of the credentials you accepted. A
	missing file holds none.
	"""
	try:
		return {line.strip() for line in path.read_text().splitlines() if line.strip()}
	except OSError:
		return set()


def add_known(path: Path, values: set[str]) -> None:
	"""
	This function adds credentials to a list of hashes, such as the accepted
	ones.
	"""
	known: set[str] = read_known(path) | {credential_hash(v) for v in values}
	path.write_text("".join(f"{h}\n" for h in sorted(known)))


def login_credentials(agent: Path) -> set[str]:
	"""
	This function returns every credential in pi's auth.json. A symlink or a
	broken file holds none.
	"""
	auth: Path = agent / "auth.json"
	if auth.is_symlink():
		return set()
	try:
		return collect_strings(json.loads(auth.read_text()))
	except (OSError, ValueError):
		return set()


def reviewed_settings(agent: Path) -> dict[str, object]:
	"""
	This function returns the settings that are not harmless. A settings file
	that cannot be read is reviewed as a whole.
	"""
	path: Path = agent / "settings.json"
	if not path.exists() and not path.is_symlink():
		return {}
	try:
		if path.is_symlink():
			raise ValueError("symlink")
		data: object = json.loads(path.read_text())
		if not isinstance(data, dict):
			raise ValueError("not an object")
	except (OSError, ValueError):
		return {"<settings.json>": file_hash(path)}
	return {k: v for k, v in data.items() if k not in HARMLESS_SETTINGS}


def file_hash(path: Path) -> str:
	"""
	This function returns what a file says: the target of a symlink, or the
	hash of its content.
	"""
	if path.is_symlink():
		return "link:" + os.readlink(path)
	try:
		return hashlib.sha256(path.read_bytes()).hexdigest()
	except OSError:
		return "unreadable"


def reviewed_files(agent: Path) -> dict[str, str]:
	"""
	This function returns every file and symlink pi loads as instructions or
	code, by its path in the agent folder, with its hash. Symlinks are never
	followed.
	"""
	found: dict[str, str] = {}
	for name in REVIEWED_FILES:
		path: Path = agent / name
		if path.exists() or path.is_symlink():
			found[name] = file_hash(path)
	for name in REVIEWED_DIRS:
		root: Path = agent / name
		if root.is_symlink() or (root.exists() and not root.is_dir()):
			found[name] = file_hash(root)
			continue
		for folder, dirs, files in os.walk(root):
			for entry in files + [d for d in dirs if (Path(folder) / d).is_symlink()]:
				path = Path(folder) / entry
				found[str(path.relative_to(agent))] = file_hash(path)
	return found


class Store:
	"""
	This class holds the accepted state: the reviewed settings, the hashes of
	the reviewed files, and the hashes of accepted credentials. It lives
	outside the agent's reach.
	"""

	def __init__(self, path: Path) -> None:
		"""
		Initialize Store in the folder path.
		"""
		self.path: Path = path
		self.baseline_path: Path = path / BASELINE
		self.known_path: Path = path / KNOWN
		self.rejected_path: Path = path / REJECTED

	def exists(self) -> bool:
		"""
		This method tells whether a state was accepted before.
		"""
		return self.baseline_path.exists()

	def baseline(self) -> dict[str, dict]:
		"""
		This method returns the accepted settings and files.
		"""
		data: dict[str, dict] = json.loads(self.baseline_path.read_text())
		return {"settings": data.get("settings", {}), "files": data.get("files", {})}

	def accept(self, agent: Path) -> None:
		"""
		This method accepts the current state, logins included.
		"""
		self.path.mkdir(parents=True, exist_ok=True)
		baseline: dict[str, object] = {
			"settings": reviewed_settings(agent),
			"files": reviewed_files(agent),
		}
		self.baseline_path.write_text(json.dumps(baseline, indent=1, sort_keys=True))
		add_known(self.known_path, login_credentials(agent))

	def trust_login(self, agent: Path) -> None:
		"""
		This method accepts the current logins only, after pi-docker --login.
		"""
		self.path.mkdir(parents=True, exist_ok=True)
		add_known(self.known_path, login_credentials(agent))


def scan(agent: Path, store: Store) -> list[Change]:
	"""
	This function returns what changed since the accepted state. The first
	scan accepts the current state and reports nothing.
	"""
	if not store.exists():
		store.accept(agent)
		return []
	baseline: dict[str, dict] = store.baseline()
	changes: list[Change] = []

	# Logins the proxy has not seen and you did not refuse before
	known: set[str] = read_known(store.known_path) | read_known(store.rejected_path)
	for value in sorted(login_credentials(agent)):
		digest: str = credential_hash(value)
		if digest not in known:
			changes.append(
				Change(
					f"auth.json credential {digest[:12]}",
					"a login pi-docker has not seen",
				)
			)

	# Settings that load code or change where data goes
	settings: dict[str, object] = reviewed_settings(agent)
	for key in sorted(set(settings) | set(baseline["settings"])):
		if settings.get(key) != baseline["settings"].get(key):
			changes.append(Change(f"settings.json {key}", "changed"))

	# Instructions and code
	for name, digest in sorted(reviewed_files(agent).items()):
		before: str | None = baseline["files"].get(name)
		if before != digest:
			changes.append(Change(name, "new" if before is None else "changed"))
	return changes


def revert(agent: Path, store: Store, quarantine: Path) -> None:
	"""
	This function undoes the changes since the accepted state: reviewed
	settings get their accepted values back, new and changed files move to
	the quarantine folder. Logins are not touched; the proxy keeps refusing
	the ones you did not accept, and they are not reported again.
	"""
	baseline: dict[str, dict] = store.baseline()
	known: set[str] = read_known(store.known_path)
	add_known(
		store.rejected_path,
		{v for v in login_credentials(agent) if credential_hash(v) not in known},
	)

	# Restore the reviewed settings
	settings: Path = agent / "settings.json"
	if reviewed_settings(agent) != baseline["settings"]:
		try:
			data: object = json.loads(settings.read_text())
		except (OSError, ValueError):
			data = {}
		if settings.is_symlink() or not isinstance(data, dict):
			move(settings, agent, quarantine)
			data = {}
		kept: dict[str, object] = {
			k: v for k, v in data.items() if k in HARMLESS_SETTINGS
		}
		kept.update(
			{k: v for k, v in baseline["settings"].items() if not k.startswith("<")}
		)
		settings.write_text(json.dumps(kept, indent=2) + "\n")

	# Move new and changed files out of the agent folder
	for name, digest in reviewed_files(agent).items():
		if baseline["files"].get(name) != digest:
			move(agent / name, agent, quarantine)


def move(path: Path, agent: Path, quarantine: Path) -> None:
	"""
	This function moves a file or symlink of the agent folder into the
	quarantine folder, keeping its path.
	"""
	target: Path = quarantine / path.relative_to(agent)
	target.parent.mkdir(parents=True, exist_ok=True)
	shutil.move(str(path), str(target))


def main(argv: list[str]) -> int:
	"""
	This function runs one command: scan prints the changes, one per line;
	accept, trust-login and revert change the store or the agent folder.
	"""
	# Read the command and the folders
	parser: argparse.ArgumentParser = argparse.ArgumentParser(prog="pi_gate.state")
	parser.add_argument("command", choices=["scan", "accept", "trust-login", "revert"])
	parser.add_argument("--agent", type=Path, required=True)
	parser.add_argument("--store", type=Path, required=True)
	parser.add_argument("--quarantine", type=Path)
	args: argparse.Namespace = parser.parse_args(argv)
	store: Store = Store(args.store)

	# Run it
	if args.command == "scan":
		for change in scan(args.agent, store):
			print(f"{change.item}\t{change.reason}")
	elif args.command == "accept":
		store.accept(args.agent)
	elif args.command == "trust-login":
		store.trust_login(args.agent)
	else:
		if args.quarantine is None:
			parser.error("revert needs --quarantine")
		revert(args.agent, store, args.quarantine)
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
