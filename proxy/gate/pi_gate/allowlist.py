#!/usr/bin/env -S uv run

"""
The allow file: hosts the user lets pi send data to, kept on the host and
read again whenever it changes, so an edit applies to running sessions.
"""

from pathlib import Path


def parse_hosts(text: str) -> frozenset[str]:
	"""
	This function returns the hosts of an allow file: one per line, lower
	case, with comments and empty lines left out.
	"""
	hosts: set[str] = set()
	for line in text.splitlines():
		fields: list[str] = line.split("#", 1)[0].split()
		if fields:
			hosts.add(fields[0].lower().rstrip("."))
	return frozenset(hosts)


class AllowList:
	"""
	This class reads the allow file and follows its changes.
	"""

	def __init__(self, path: Path) -> None:
		"""
		Initialize AllowList. The file may not exist.
		"""
		self.path: Path = path
		self.stamp: tuple[float, int] | None = None
		self.cached: frozenset[str] = frozenset()

	def hosts(self) -> frozenset[str]:
		"""
		This method returns the hosts in the file, read again when the file
		changed. A missing or unreadable file allows nothing.
		"""
		try:
			info = self.path.stat()
			stamp: tuple[float, int] = (info.st_mtime, info.st_size)
			if stamp != self.stamp:
				self.cached = parse_hosts(self.path.read_text())
				self.stamp = stamp
		except OSError:
			self.cached = frozenset()
			self.stamp = None
		return self.cached
