#!/usr/bin/env -S uv run

"""
The decision log: one JSON line per decision, in a file outside the agent's
reach and as a short line on stdout.
"""

import json
import re
import sys
import time
from pathlib import Path
from typing import TextIO

# Control characters, which could steer a terminal that shows the log
_CONTROL: re.Pattern[str] = re.compile("[\x00-\x1f\x7f-\x9f]")


class EventLog:
	"""
	This class writes decisions of the gate. Values that were masked never
	appear in it, only their placeholders.
	"""

	def __init__(self, path: Path | None, stream: TextIO = sys.stdout) -> None:
		"""
		Initialize EventLog. Without a path, it only writes to the stream.
		"""
		self.path: Path | None = path
		self.stream: TextIO = stream
		if path is not None:
			path.parent.mkdir(parents=True, exist_ok=True)

	def write(self, action: str, **fields: object) -> None:
		"""
		This method records one decision.
		"""
		# Build the record
		record: dict[str, object] = {
			"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
			"action": action,
		}
		record.update(fields)

		# Append it to the file and print a short line
		if self.path is not None:
			with self.path.open("a") as file:
				file.write(json.dumps(record) + "\n")
		details: str = " ".join(f"{k}={v}" for k, v in fields.items())
		line: str = _CONTROL.sub("?", f"pi-gate {action} {details}")
		print(line, file=self.stream, flush=True)
