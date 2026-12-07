#!/usr/bin/env bash
#
# Smoke test for the image and bin/pi-docker. Runs the wrapper in a throwaway
# git project and checks that the hardening is in place. Needs a built image.

set -euo pipefail

WRAPPER="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/bin/pi-docker"
WORK="$(mktemp -d)"
export PI_DOCKER_HOME="$WORK/state"
trap 'rm -rf "$WORK"' EXIT

fail() {
	# Print a failure and exit
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

in_container() {
	# Run a shell snippet in the container and print its output. The exit
	# status is ignored, because some checks expect the snippet to fail.
	# Wrapper options can follow the snippet.
	local snippet="$1"
	shift
	printf '%s\n' "$snippet" | "$WRAPPER" "$@" --shell -s 2>&1 || true
}

http_code() {
	# Print the curl snippet that prints the HTTP status of a URL, or 000
	printf 'curl -s -m 10 -o /dev/null -w "%%{http_code}" %s' "$1"
}

# Create a throwaway project
mkdir -p "$WORK/project"
cd "$WORK/project"
git init -q
echo "hello" >README

# Check that pi starts
"$WRAPPER" -- --version | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+' || fail "pi --version"

# Check the runtime hardening
in_container 'id -u' | grep -qvx 0 || fail "runs as root"
in_container 'grep CapEff /proc/self/status' | grep -q '0000000000000000' || fail "capabilities"
in_container 'grep NoNewPrivs /proc/self/status' | grep -q '1' || fail "no-new-privileges"
in_container 'touch /usr/x' | grep -q 'Read-only' || fail "root filesystem writable"
in_container 'touch .git/hooks/x' | grep -q 'Read-only' || fail ".git/hooks writable"

# Check the privacy defaults
# shellcheck disable=SC2016 # Expands in the container
in_container 'echo "$PI_TELEMETRY"' | grep -qx '0' || fail "telemetry not disabled"

# Check that the workspace and the state directory are writable
in_container 'touch created && touch ~/.pi/agent/created' >/dev/null
[ -f "$WORK/project/created" ] || fail "workspace not writable"
[ -f "$PI_DOCKER_HOME/agent/created" ] || fail "state directory not writable"

# Check level 1: only the model provider is reachable, through the proxy
in_container "$(http_code https://api.anthropic.com/v1/models)" | grep -qx 401 ||
	fail "level 1: provider not reachable"
# shellcheck disable=SC2016 # Runs in the container
in_container 'node -e "fetch(process.argv[1]).then(r => console.log(r.status))" https://api.anthropic.com/v1/models' |
	grep -qx 401 || fail "level 1: Node fetch ignores the proxy"
in_container "$(http_code https://example.com)" | grep -qx 000 ||
	fail "level 1: other host reachable"
in_container "$(http_code https://1.1.1.1)" | grep -qx 000 ||
	fail "level 1: raw IP reachable"
in_container "curl -s -m 5 --noproxy '*' https://1.1.1.1 || echo blocked" | grep -q blocked ||
	fail "level 1: direct connection without the proxy"
in_container 'getent hosts example.com || echo blocked' | grep -q blocked ||
	fail "level 1: external DNS resolves"
in_container "$(http_code https://example.com)" --allow example.com | grep -qx 200 ||
	fail "level 1: --allow does not allow the host"

# Check level 0: the open network of v0.2
in_container "$(http_code https://example.com)" --open-network | grep -qx 200 ||
	fail "level 0: network not open"

# Check that every session cleaned up its proxy and network
[ -z "$(docker ps -aq --filter label=pi-docker.session)" ] || fail "proxy left behind"
[ -z "$(docker network ls -q --filter label=pi-docker.session)" ] ||
	fail "session network left behind"

echo "smoke test passed"
