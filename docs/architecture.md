# Architecture

How the parts of pi-docker fit together. What each part protects against is
in the [threat model](threat-model.md); how to use it is in the
[README](../README.md).

## The parts

```text
host                          containers of one session
─────────────────────────     ───────────────────────────────────────────
bin/pi-docker  ──starts──▶    pi-docker (agent image)
  lib/*.sh                       pi, on an internal network, no route out
                                     │ HTTP(S)_PROXY
                              ──starts──▶ egress proxy, the only way out
                                 level 1: tinyproxy   (proxy/tinyproxy)
                                 level 2: pi-gate     (proxy/gate, target gate)
                                 level 3: pi-gate + pi-guard (target guard)
                              ──runs───▶ state review, no network
                                 python -m pi_gate.state (gate image)
```

- **Wrapper** (`bin/pi-docker`, `lib/`): checks the working directory and
  mounts, protects and reviews git metadata, reviews pi's shared state folder,
  starts the proxy and the agent, and cleans up.
- **Agent image** (`Dockerfile`, `npm/`, `image/`): pi with a locked
  dependency tree, as an unprivileged user on a read-only root.
- **Level 1 proxy** (`proxy/tinyproxy/`): an allow list of hosts, nothing is
  decrypted.
- **Gate** (`proxy/gate/`): mitmproxy with the pi-gate addon. It decrypts
  with a CA that exists for one session only.
- **Providers** (`proxy/providers.txt`): the API and login hosts of each model
  provider, read by the wrapper and the gate.

## The wrapper

`bin/pi-docker` only finds the repository and loads the modules in `lib/`.
They are plain bash 3.2 and share globals; `lib/settings.sh` sets them all.

| Module | What it does |
|---|---|
| `settings.sh` | Settings from `PI_DOCKER_*` and fixed values of the image |
| `ui.sh` | Errors, colours, yes/no questions, host lists |
| `platform.sh` | Docker or Podman, Windows paths, hashing, random ids |
| `paths.sh` | Symlink resolution and the paths the agent must never get |
| `mounts.sh` | `--mount-ro`, `--mount-rw` and `mounts.txt` |
| `git.sh` | Mounts `.git` safely and reviews it, config included, before and after a session |
| `state.sh` | Prepares `~/.pi-docker` and reviews it before and after a session |
| `hosts.sh` | Provider hosts, the allow file, `--allow`, `--save`, `--list` |
| `forge.sh` | Checks the forges file and gives the agent's tools their placeholders |
| `proxy.sh` | Session network, egress proxy and the proxy settings for pi |
| `report.sh` | What the gate's log says after a session (unused hosts, pi-guard) |
| `images.sh` | `--build` and the check that the images exist |
| `update.sh` | The new-release notice (also shown in pi by `image/update-notice.ts`) and `--update` |
| `cli.sh` | `--help` and the wrapper options |
| `run.sh` | `main`: the order of one session, and the `docker run` of pi |

One session, in the order of `main` in `lib/run.sh`:

1. Read the options, check the level and the hosts, pick the user, check the
   images.
2. Refuse a working directory that holds your home or touches protected
   paths; create pi's state folder.
3. Mount `.git` so it cannot run code on the host, then review git metadata
   and the state folder for changes since the last session.
4. Collect the run arguments: git identity, login ports, limits, mounts.
5. Start the proxy of the level and route pi through it.
6. Run pi. Then review git metadata and the state folder again; the exit
   trap reports and removes the proxy and the session network.

On Windows, the same wrapper runs in WSL or Git Bash.

## The gate

`proxy/gate/pi_gate/` is one Python package in three layers. Lower layers
never import higher ones.

| Layer | Modules | What it does |
|---|---|---|
| Hooks | `addon.py` | The mitmproxy hooks of `Gate`. They pick the check for a flow and block on any error. |
| Checks | `checks/` | Judge one flow and block it with a reason the agent can pass on. |
| Detection | `detect/` | Pure logic without mitmproxy: what counts as a secret, a credential, a public address, readable text, an injection. |

Shared by all of them: `config.py` (settings from `PI_GATE_*`), `hosts.py`
(host kinds and the allow file in `allowlist.py`), `forges.py` (the forges
file; `forge_cli.py` is what the wrapper runs on it), `detect/forge_rules.py`
(which git, API and push requests are fine), `eventlog.py` (the decision
log), `known.py` (hashes of the credentials you accepted).

| Check | Applies to | Rule |
|---|---|---|
| `checks/credentials.py` | provider (`api`) and login (`auth`) hosts | only your own credentials; login hosts only refreshes of your token; new tokens are learned from those refreshes |
| `checks/web.py` | web hosts | read only: GET and HEAD, short URLs, small headers, a byte budget per session |
| `checks/destination.py` | web hosts | public addresses only, connect to the checked address |
| `checks/forge.py` | forge hosts (`forges.toml`) | fetch and push of listed repositories, issues and pull requests; the token is added here, never in the agent |
| `checks/masking.py` | every request that passed | secrets and personal data become placeholders |
| `checks/injection.py` | web responses, level 3 | pi-guard reads them first; flagged pages are blocked, long ones cut |

A request walks through `Gate.check_request`: port, Host header, decodable
body, then the check of its host kind, then masking. A forge request that is
not about a listed repository is judged like any web request. A response walks through
`Gate.response`: token learning, then pi-guard.

`state/` is the state review the wrapper runs: `agent.py` reads what the
agent folder holds, `store.py` keeps the accepted state, `review.py` compares
and undoes, `__main__.py` is the command line.

## Tests

- `proxy/gate/tests/`: unit tests of the gate, `uv run pytest` in `proxy/gate`.
- `tests/smoke.sh`: the wrapper and the images end to end, against built
  images; `tests/sink.py` is the fake website it attacks.
