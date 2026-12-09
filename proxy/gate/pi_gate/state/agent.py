#!/usr/bin/env -S uv run

"""
What the agent folder holds that the state review looks at: logins, the
settings that are not harmless, and the files pi loads as instructions or code.
"""

import hashlib
import json
import os
from pathlib import Path

from pi_gate.detect.credentials import collect_strings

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
