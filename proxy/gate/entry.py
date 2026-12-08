#!/usr/bin/env -S uv run

"""
Entry script for mitmdump: loads the gate with the configuration from the
environment. When the gate cannot load, mitmdump would carry on as an open
proxy, so the whole process exits instead.
"""

import os
import sys
import traceback

try:
	from pi_gate.addon import Gate
	from pi_gate.config import Config

	addons: list[object] = [Gate(Config.from_env())]
except Exception:
	traceback.print_exc()
	sys.stderr.flush()
	os._exit(1)
