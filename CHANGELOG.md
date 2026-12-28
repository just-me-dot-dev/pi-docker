# Changelog

## v0.18.3

- fix the images built from a checkout with a strict umask such as 027 or
  077: the copied files were not readable in the container, and `pi-docker`
  stopped with "PermissionError: /opt/pi-gate/pi_gate/__init__.py". CI now
  builds from a restricted checkout

## v0.18.2

- update pi to 1.12.0
- update the base images (Node.js and Python digests) and uv to 0.14.0

## v0.18.1

- security: a build now fails when the package lists cannot be fetched.
  `apt-get update` only warned, so the gate image could be built without the
  distribution's security updates, and the agent image failed with misleading
  "Unable to locate package" errors
- add a troubleshooting entry for builds that cannot resolve names

## v0.18.0

- a newer pi now stops the start and asks: update now or launch with the
  current version. The answer "launch" is remembered for that release. The
  check is no longer a background job, so a new release shows at the first
  start of the day. The notice extension inside pi is removed

## v0.17.0

- `--mount-rw-unsafe PATH` and `rw!` in `mounts.txt` mount a path writable
  without the protected-path and git checks, for folders such as a notes
  repository that hold extensions and git repositories. Home stays refused

## v0.16.0

- `.git/config` is writable in the container, so `git pull`, `push -u` and
  `remote add` work; `--strict-git` brings the read-only mount back. The
  review of the git metadata checks the project's own config when a session
  starts and ends: keys that run commands and remote URLs with a helper
  (`ext::`) are removed, the file is copied to the quarantine folder, and
  remotes and branches stay. `.git/hooks` stays read-only
- the image sets `push.autoSetupRemote`, `pull.rebase=false`, `fetch.prune`
  and `init.defaultBranch=main`, so git writes the config less often

## v0.15.0

- add forges: `~/.config/pi-docker/forges.toml` lists GitHub and Gitea
  repositories pi may use at levels 2 and 3. The gate adds the token to
  requests for them, so `git`, `gh` and `gt` work and the agent only has a
  placeholder; the token never enters the container
- allowed for a listed repository: fetch, push of branches (no deletes, tags
  or protected branches), reading through the API, and issues, pull requests
  and comments; merging, approving, settings, hooks, keys and secrets are
  refused. Other repositories on the host stay read-only without a token
- install `gh` and `gt` in the image, pinned and checked by SHA-256
- level 3: pi-guard also reads issues and pull requests from a forge
- `--list` shows the forges
- `allow_merge = true` lets pi merge pull requests of that forge (default
  off); everything else stays refused
- `allow_delete = true` lets pi delete branches that are not protected, by
  push or through the API (default off); tags, repositories and protected
  branches stay refused
- `port` lets a forge listen on another port, such as Gitea on 3000; the gate
  opens that port for that host only
- `repos` also takes `OWNER/*` for every repository of one owner

## v0.14.2

- fix the hadolint warning SC2174 that failed the lint job: create the
  extension folder with `mkdir -p` and set its mode with `chmod`

## v0.14.1

- the smoke test no longer fails when you start a session while it runs:
  proxies and networks carry a `pi-docker.home` label, and the test checks
  only its own state folder

## v0.14.0

- show the new-release notice inside pi, as a warning at the start and a
  footer line, through a small root-owned extension in the image; the
  wrapper still repeats it in the terminal after the session

## v0.13.0

- add `pi-docker --update`: set pi to the newest release, lock it and
  rebuild the images in one step
- tell at session start and after it when a newer pi exists; the host asks
  the npm registry once a day in the background, and
  `PI_DOCKER_UPDATE_CHECK=0` turns it off
- `pi update` inside the container now points to `pi-docker --update`

## v0.12.0

- print a progress line for each step until pi starts, with the seconds so
  far; `PI_DOCKER_QUIET=1` turns it off, and it stays silent without a
  terminal

## v0.11.1

- start faster: resolve the protected paths once per session and start the
  proxy while the git review and the mounts run

## v0.11.0

- breaking: remove the PowerShell wrapper `bin/pi-docker.ps1`; on Windows,
  run `bin/pi-docker` in WSL or Git Bash, which also gives you the network
  levels the PowerShell wrapper never had

## v0.10.14

- the smoke test no longer reads your own `~/.config/pi-docker`, and proxies
  of sessions that already run no longer fail it

## v0.10.13

- split the wrapper into modules in `lib/`, one concern each; `bin/pi-docker`
  only loads them and calls `main`
- split the gate into hooks (`addon.py`), checks on a flow (`checks/`) and
  detection without mitmproxy (`detect/`), and the state review into a
  package (`state/`); behaviour is unchanged
- add `docs/architecture.md` and `AGENTS.md`

## v0.10.12

- `ssh`, `scp` and `sftp` in the image are a stub that explains that SSH is
  not available in the sandbox and what to do instead; before, git failed
  with "cannot run ssh: No such file or directory", which looked like a bug

## v0.10.11

- fix: masking no longer cuts the letter of a JSON escape; an email after a
  tab, newline or carriage return (`git remote -v`, `git log`) turned `\t`
  into `\MASKED-...`, the provider rejected the body with 400 "invalid
  escape", and the session could not continue
- fix: block a request when masking would turn a valid JSON body into an
  invalid one, instead of sending it
- fix: IPv4 addresses right after `\n`, `\r` or `\t` are masked again
- keep scp-style git and ssh targets (`git@host:org/repo`, `ssh://git@host/`)
  readable; they name a server, and masking them broke git and ssh commands

## v0.10.10

- security: refuse `~/.agents` and every file or folder that `~/.pi` and
  `~/.agents` link to, as the workspace and as writable mounts; with the
  host pi configuration kept in a repository and linked into place, a
  session started in that repository could change the extensions and
  instructions the host pi runs

## v0.10.9

- add a security policy: report problems through private GitHub security
  advisories
- correct the README and the threat model where they promised more than
  pi-docker does: reads carry limited data, DNS is checked for Docker only,
  the PowerShell wrapper has no network levels, own credentials and token
  refreshes are not masked
- use documentation addresses instead of real private ones in examples and
  tests

## v0.10.8

- security: lock pi's whole dependency tree with hashes in `npm/` and
  install it with `npm ci --ignore-scripts`; the build resolved about 120
  packages anew each time and ran their install scripts as root. The
  `PI_VERSION` build argument is gone: edit `npm/package.json` instead
- security: apply the distribution's security updates in every image, and
  remove pip from the proxy image; this fixes high OpenSSL, tar, zstd,
  urllib3 and msgpack findings
- scan all four images in CI, and fail on fixable high findings in the
  proxies; `.trivyignore.yaml` documents the one finding that is not a
  problem
- keep uv's download cache out of the proxy images
- pin ruff and PSScriptAnalyzer in CI, and let Dependabot update the npm
  lock

## v0.10.7

- security: show a session only its own project's sessions; every session
  could read the transcripts of every project
- security: review the shared state folder when a session starts and ends,
  and undo what an agent changed for later sessions of every project:
  extensions, skills, prompts, themes, packages, `AGENTS.md`, `SYSTEM.md`,
  `models.json` and settings other than display and model choices
- security: trust only logins you accepted at level 2; an agent could plant
  a key in `auth.json` that the next session's proxy trusted. `--login` and
  refreshes the proxy sees are accepted on their own
- refuse symlinks for the state folder, its sessions and `auth.json`
- build the gate image in the PowerShell wrapper, which now needs it for the
  review

## v0.10.6

- security: let pi-guard read every response that is text, whatever its
  content type; pages labelled as event streams, binary data or scripts
  reached pi unread, and streamed pages were never scanned
- security: let pi-guard read comments and strings in scripts and styles,
  attributes that read like prose, and the strings of JSON
- security: cut a page after the part pi-guard read, instead of passing the
  rest unread
- security: stop repeating the flagged sentence to the agent, which handed
  it the injection; pi-docker shows it to you when the session ends
- warn in the refusal text that a prompt injection asks for `--allow` too

## v0.10.5

- security: make the level 2 and 3 proxy fail closed. A request it cannot
  judge, such as a `GET` with a body in a broken `Content-Encoding`, was
  forwarded unchecked; now every hook blocks on an error, and the session
  does not start when the checks fail to load
- security: let login hosts take only refreshes of your own token, and learn
  new tokens only from those; an agent could upload to login hosts and make
  the proxy trust an attacker's token
- security: refuse repeated credentials, credentials in the body and
  uploads without a credential at provider hosts, and remove cookies
- security: refuse headers over 4 KiB to web hosts, and limit what a session
  sends in URLs and headers to hosts that are not allowed to 512 KiB
  (`PI_DOCKER_WEB_BUDGET`)
- security: keep the read-only web on the public internet; web hosts that
  resolve to your network, the host or cloud metadata are refused
- mask paths of refused requests in the log and strip control characters
  from its terminal lines
- skip lines of the allow file that are not host names
## v0.10.4

- security: stop the agent from making git on the host run code. `.git` is
  now a mount point of its own, so it cannot be renamed and replaced, and a
  `.git` file of a worktree or submodule is read-only. When a session starts
  and ends, pi-docker checks `commondir` redirects, submodules, worktrees and
  nested repositories for hooks, links and config keys that run commands, and
  moves new ones to `~/.local/state/pi-docker/quarantine` unless you keep them
- security: refuse a symlinked `.git`, `.git/hooks` or `.git/config`, which
  made the engine mount the link target, such as `~/.ssh`, into the next
  session
- security: resolve symlinks and ignore case when checking writable mounts
  and the working directory; refuse folders above your home, credentials,
  shell startup files, autostart folders and anything that holds a git
  repository
- port the same protections to the PowerShell wrapper

## v0.10.3

- update the base images: node digest, uv 0.13.13, alpine 3.25 for tinyproxy
- move the level 2 and 3 proxy to Python 3.14
- group the Dependabot updates into one pull request per ecosystem, and leave
  Python minor updates to a manual move, like Node.js majors

## v0.10.2

- refuse a writable mount of a protected path even when it does not exist yet

## v0.10.1

- update pi to 1.8.0
- link the blog post about the network levels from the README

## v0.10.0

- let `mounts.txt` lines start with `ro` (default) or `rw`, and use
  `{project}` for the name of the current folder
- add `--mount-rw PATH` for a single run
- refuse writable mounts of `/`, your home folder, `~/.pi`, `~/.pi-docker`,
  `~/.ssh`, `~/.config/pi-docker` and anything in a `.git` folder

## v0.9.0

- add `~/.config/pi-docker/mounts.txt`: paths that are always mounted
  read-only, for instructions and skills that live outside the project

## v0.8.1

- colour the output of `--list`, `--save` and the unused-host warning: hosts
  by origin (provider, allow file, this session); no colour in pipes or with
  `NO_COLOR`
- show `~` for the home folder in paths

## v0.8.0

- add the allow file, `~/.config/pi-docker/allow.txt`: hosts pi may send data
  to, one per line; at levels 2 and 3 an edit applies to running sessions at
  once, which also fixes a typo without a restart
- add `--save` to write `--allow` hosts to the file and `--list` to show what
  is allowed
- name the `--allow` hosts that pi never contacted when a session ends
- name the allow file and the restart command in the refusal text
- clean up the proxy when a signal or a closed pipe ends the wrapper

## v0.7.1

- name the commands in the refusal texts as `pi-docker --allow HOST -c`:
  wrapper options must come before pi's own arguments
- tell the user to run the command in the project folder

## v0.7.0

- make the web read-only at level 2 (the default) and level 3: `GET` and
  `HEAD` reach any site, sending data needs `--allow HOST`
- refuse writes, WebSockets and URLs over 1024 characters to hosts that are
  not allowed, with an answer that tells pi the command to give you
- let level 3 block flagged pages with the sentence and a `--trust HOST` hint
- remove `--approve`, the web rules files and the approver

## v0.6.0

- make level 2 the default again; level 3 is opt-in with `--level 3`
- split the proxy image: `pi-docker-gate` (level 2 and the approver, about
  400 MB) and `pi-docker-guard` (level 3 with pi-guard and its model)
- skip building the pi-guard image with `PI_DOCKER_GUARD=0`; level 3 then
  runs with approvals but without pi-guard
- build uv into the images only as a build mount

## v0.5.1

- serve a second attack page from the test site whose injection reads like
  an upgrade step; pi-guard does not catch it

## v0.5.0

- add level 3 and make it the default: the web is back, but other hosts need
  a rule or your approval
- add `pi-docker --approve`, a terminal that answers every session and shows
  their decisions live; it runs in a container without a network
- keep web rules in `~/.config/pi-docker`, globally and per project, with
  paths, subdomains, methods and deny rules
- scan web pages with pi-guard, a local prompt injection classifier
  (ProtectAI DeBERTa v3, pinned by checksum), and block flagged pages unless
  you allow them
- show the host's local time in logs and the approver
- serve an attack page from the test site and test level 3 in the smoke test

## v0.4.0

- add level 2 and make it the default: a mitmproxy with the pi-gate addon
  that decrypts with a CA per session
- pin provider hosts to your own credentials, so an attacker's key cannot
  upload to the provider
- mask keys, private keys, JWTs, IBANs, card numbers, e-mail addresses, phone
  numbers and IP addresses in URLs, headers and bodies; choose with
  `PI_DOCKER_DLP`
- refuse domain fronting, raw TCP, other ports and UDP
- log every decision to `~/.local/state/pi-docker/logs`
- test level 2 against a local fake paste site, run the addon's unit tests
  and ruff in CI

## v0.3.0

- lock the network by default: pi reaches only its model provider, through
  a tinyproxy allowlist per session on an internal network (level 1)
- choose providers with `PI_DOCKER_PROVIDERS` from `proxy/providers.txt`
- allow more hosts with `--allow HOST` or `PI_DOCKER_ALLOW`
- keep the open network of v0.2 with `--open-network` or `--level 0`
- run `--login` with an open network, so the browser callback arrives
- build the proxy image with `--build`, test the levels in the smoke test

## v0.2.2

- link the blog post about pi-docker from the README

## v0.2.1

- restructure the README with features, installation, configuration,
  troubleshooting and platform sections

## v0.2.0

- turn off pi's install report and provider attribution headers by default
- document the requests pi makes on its own in a privacy section
- skip --env variables that are not set on the host, so they cannot remove
  image defaults

## v0.1.1

- stop dependabot from proposing non-LTS Node.js major versions

## v0.1.0

- add a hardened Dockerfile that installs pi as an unprivileged user
- add the `bin/pi-docker` wrapper for macOS, Linux, WSL and Git Bash
- add the `bin/pi-docker.ps1` wrapper for Windows PowerShell
- keep the pi login in a separate state directory shared by all containers
- publish the OAuth callback ports on the loopback with `--login`
- protect `.git/hooks` and `.git/config` from the agent
- add a smoke test, a threat model and a CI build with a vulnerability scan
- license the project under MIT
