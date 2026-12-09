#!/usr/bin/env -S uv run

"""
The command line of the state review: `python -m pi_gate.state COMMAND`.
"""

import argparse
import sys
from pathlib import Path

from pi_gate.state.review import revert, scan
from pi_gate.state.store import Store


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
