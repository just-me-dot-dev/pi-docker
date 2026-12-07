# Changelog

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
