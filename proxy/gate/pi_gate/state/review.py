#!/usr/bin/env -S uv run

"""
The review itself: what changed since the accepted state, and how to undo it.
"""

import json
import shutil
from dataclasses import dataclass
from pathlib import Path

from pi_gate.known import add_known, credential_hash, read_known
from pi_gate.state.agent import (
	HARMLESS_SETTINGS,
	login_credentials,
	reviewed_files,
	reviewed_settings,
)
from pi_gate.state.store import Store


@dataclass(frozen=True)
class Change:
	"""
	This class describes one difference to the accepted state: what changed
	and why it matters.
	"""

	item: str
	reason: str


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
