#!/usr/bin/env -S uv run

"""
The store of the accepted state, outside the agent's reach.
"""

import json
from pathlib import Path

from pi_gate.known import add_known
from pi_gate.state.agent import login_credentials, reviewed_files, reviewed_settings

# Files of the store
BASELINE: str = "baseline.json"
KNOWN: str = "credentials.sha256"
REJECTED: str = "rejected.sha256"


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
