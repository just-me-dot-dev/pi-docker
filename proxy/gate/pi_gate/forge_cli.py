#!/usr/bin/env -S uv run

"""
The command line of the forges file: `python -m pi_gate.forge_cli COMMAND`.
The wrapper runs it on the host's file, without a network, to check the file
and to learn which placeholders the agent's tools need.
"""

import argparse
import sys
from pathlib import Path

from pi_gate.forges import Forge, Forges, load_forges

# What the agent's tools get instead of a token. The gate replaces it.
PLACEHOLDER: str = "pi-docker-placeholder"


def agent_env(forges: Forges) -> list[str]:
	"""
	This function returns the NAME=value lines the agent's tools need: gh
	reads GH_TOKEN, gt reads GITEA_TOKEN and its host. The first forge of each
	flavor wins.
	"""
	lines: list[str] = []
	seen: set[str] = set()
	for forge in forges.forges:
		if forge.flavor in seen:
			continue
		seen.add(forge.flavor)
		if forge.flavor == "github":
			lines.append(f"GH_TOKEN={PLACEHOLDER}")
		else:
			scheme: str = "http" if forge.allow_http else "https"
			default: int = 80 if forge.allow_http else 443
			port: str = "" if forge.port == default else f":{forge.port}"
			lines.append(f"GITEA_TOKEN={PLACEHOLDER}")
			lines.append(f"GITEA_CLI_HOST={scheme}://{forge.host}{port}")
	return lines


def describe(forge: Forge) -> str:
	"""
	This function returns one line about a forge, without its token.
	"""
	repos: str = " ".join(sorted(forge.repos))
	return f"{forge.host}\t{forge.flavor}\t{repos}"


def main(argv: list[str]) -> int:
	"""
	This function runs one command: env prints the lines for the agent, list
	describes the forges. A wrong file ends with a message and status 1.
	"""
	# Read the command and the file
	parser: argparse.ArgumentParser = argparse.ArgumentParser(prog="pi_gate.forge_cli")
	parser.add_argument("command", choices=["env", "list"])
	parser.add_argument("--file", type=Path, required=True)
	args: argparse.Namespace = parser.parse_args(argv)
	try:
		forges: Forges = load_forges(args.file)
	except ValueError as error:
		print(f"forges file: {error}", file=sys.stderr)
		return 1

	# Print what the wrapper asked for
	if args.command == "env":
		lines: list[str] = agent_env(forges)
	else:
		lines = [describe(forge) for forge in forges.forges]
	for line in lines:
		print(line)
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
