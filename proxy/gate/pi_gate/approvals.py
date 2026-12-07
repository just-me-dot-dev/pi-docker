#!/usr/bin/env -S uv run

"""
The proxy side of approvals: questions go to a folder that only the proxy
and `pi-docker --approve` on your host can see, never the agent.
"""

import asyncio
import json
import time
import uuid
from pathlib import Path

# An approver counts as running when it touched its file this recently
ALIVE_SECONDS: float = 3.0

# How often the proxy looks for an answer
POLL_SECONDS: float = 0.2


class Approvals:
	"""
	This class asks the approver about a request and waits for the answer.
	"""

	def __init__(self, directory: Path, timeout: float) -> None:
		"""
		Initialize Approvals with the session's approval folder.
		"""
		self.directory: Path = directory
		self.timeout: float = timeout
		self.pending: Path = directory / "pending"
		self.answers: Path = directory / "answers"

	def approver_alive(self) -> bool:
		"""
		This method tells whether `pi-docker --approve` is running.
		"""
		try:
			age: float = time.time() - (self.directory / "approver").stat().st_mtime
		except OSError:
			return False
		return age < ALIVE_SECONDS

	async def ask(self, question: dict[str, object]) -> str:
		"""
		This method asks one question and returns the answer, "timeout" when
		nobody answered in time, or "no-approver" when none is running.
		"""
		if not self.approver_alive():
			return "no-approver"

		# Write the question atomically, so the approver never reads half
		self.pending.mkdir(parents=True, exist_ok=True)
		self.answers.mkdir(parents=True, exist_ok=True)
		ident: str = uuid.uuid4().hex[:12]
		question = {"id": ident, "time": time.time(), **question}
		file: Path = self.pending / f"{ident}.json"
		temporary: Path = self.pending / f".{ident}.tmp"
		temporary.write_text(json.dumps(question))
		temporary.rename(file)

		# Wait for the answer, then clean up both files
		answer_file: Path = self.answers / ident
		deadline: float = time.monotonic() + self.timeout
		try:
			while time.monotonic() < deadline:
				if answer_file.exists():
					return answer_file.read_text().strip() or "deny"
				await asyncio.sleep(POLL_SECONDS)
			return "timeout"
		finally:
			file.unlink(missing_ok=True)
			answer_file.unlink(missing_ok=True)
