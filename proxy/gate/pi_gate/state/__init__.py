#!/usr/bin/env -S uv run

"""
The state review. pi-docker's state folder is shared by every project, so an
agent could plant code, instructions or settings there that a later session
of another project loads, or a login that the proxy would trust. This package
compares the state folder with the state you last accepted. The wrapper runs
it without a network as `python -m pi_gate.state COMMAND`.
"""
