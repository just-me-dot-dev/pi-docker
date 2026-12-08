#!/usr/bin/env -S uv run

"""
Entry script for mitmdump: loads the gate with the configuration from the
environment.
"""

from pi_gate.addon import Gate
from pi_gate.config import Config

addons: list[Gate] = [Gate(Config.from_env())]
