# pi-docker

Runs the pi coding agent in a hardened container, with an egress proxy per
session. This repository is public.

- How the parts fit together: [docs/architecture.md](docs/architecture.md).
- What is protected and what is not: [docs/threat-model.md](docs/threat-model.md).
- Usage: [README.md](README.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## Rules for changes

- **Fail closed.** Every gate hook blocks when it cannot judge a flow. A new
  check must do the same.
- **The wrapper is bash 3.2.** No associative arrays, no `${var,,}`, no
  `mapfile`. Expand arrays that may be empty as `${a[@]+"${a[@]}"}`.
- **One module, one concern.** New wrapper code goes into the matching
  `lib/*.sh` module; `main` in `lib/run.sh` only calls functions in order.
  New gate logic without mitmproxy goes into `detect/`, a rule on a flow into
  `checks/`, and `addon.py` only routes.
- **Security changes update the threat model**, and the README when users see
  them.

## Checks before a commit

```sh
shellcheck --external-sources --check-sourced bin/pi-docker tests/smoke.sh
uvx ruff check . && uvx ruff format --check .
(cd proxy/gate && uv run pytest -q)
bin/pi-docker --build && tests/smoke.sh   # needs Docker
```

The version is the latest entry in `CHANGELOG.md`.
