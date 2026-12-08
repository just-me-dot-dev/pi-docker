# Security policy

`pi-docker` is a security tool, so a weakness in it matters. Please report
security problems privately through
[GitHub security advisories](https://github.com/just-me-dot-dev/pi-docker/security/advisories/new),
not in a public issue.

Include what you did, what you expected and what happened instead, and the
pi-docker version from the [changelog](CHANGELOG.md). A failing command or a
change to `tests/smoke.sh` that shows the problem helps most.

Only the latest version gets fixes. What `pi-docker` does and does not
protect is described in the [threat model](docs/threat-model.md); a way
around a protection listed there is a vulnerability, a limit listed under
"What the container does NOT protect" is not.
