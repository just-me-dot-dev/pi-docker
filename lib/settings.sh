# shellcheck shell=bash
# shellcheck disable=SC2034 # The other modules read these
#
# Settings and fixed values. Everything a user can change comes from a
# PI_DOCKER_* variable.

# Settings, overridable from the environment
IMAGE="${PI_DOCKER_IMAGE:-pi-docker:latest}"
PROXY_IMAGE="${PI_DOCKER_PROXY_IMAGE:-pi-docker-proxy:latest}"
GATE_IMAGE="${PI_DOCKER_GATE_IMAGE:-pi-docker-gate:latest}"
GUARD_IMAGE="${PI_DOCKER_GUARD_IMAGE:-pi-docker-guard:latest}"
LEVEL="${PI_DOCKER_LEVEL:-2}"
DLP="${PI_DOCKER_DLP:-keys pii network}"
GUARD="${PI_DOCKER_GUARD:-1}"
QUIET="${PI_DOCKER_QUIET:-0}"
GUARD_THRESHOLD="${PI_DOCKER_GUARD_THRESHOLD:-0.92}"
WEB_BUDGET="${PI_DOCKER_WEB_BUDGET:-512k}"
STATE_ROOT="${XDG_STATE_HOME:-$HOME/.local/state}/pi-docker"
LOG_DIR="${PI_DOCKER_LOG_DIR:-$STATE_ROOT/logs}"
GIT_SIG_DIR="$STATE_ROOT/git"
QUARANTINE_DIR="$STATE_ROOT/quarantine"
STATE_STORE="$STATE_ROOT/state"
PROVIDERS="${PI_DOCKER_PROVIDERS:-anthropic}"
ALLOW="${PI_DOCKER_ALLOW:-}"
CONFIG_DIR="${PI_DOCKER_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/pi-docker}"
ALLOW_FILE="$CONFIG_DIR/allow.txt"
FORGES_FILE="$CONFIG_DIR/forges.toml"
TILDE='~'
ALLOW_FILE_SHORT="${ALLOW_FILE/#"$HOME"/$TILDE}"
FORGES_FILE_SHORT="${FORGES_FILE/#"$HOME"/$TILDE}"

# Colours only on a terminal, decided once because command substitutions
# have a pipe as stdout
COLOR_OUT=0
COLOR_ERR=0
if [ -z "${NO_COLOR:-}" ]; then
	if [ -t 1 ]; then COLOR_OUT=1; fi
	if [ -t 2 ]; then COLOR_ERR=1; fi
fi
TRUST="${PI_DOCKER_TRUST:-}"
STATE_DIR="${PI_DOCKER_HOME:-$HOME/.pi-docker}"
MEMORY="${PI_DOCKER_MEMORY:-4g}"
PIDS="${PI_DOCKER_PIDS:-1024}"
CPUS="${PI_DOCKER_CPUS:-}"

# Fixed values of the image
CONTAINER_HOME="/home/pi"
IMAGE_UID="1000"
IMAGE_GID="1000"
NOTICE_EXTENSION="/usr/local/lib/pi-docker/update-notice.ts"

# OAuth callback ports of pi's providers (OpenAI 1455, Radius 1456,
# Anthropic 53692). Providers with a random port fall back to pasting the URL.
OAUTH_PORTS="1455 1456 53692"

# Egress proxy: the shared network it uses to reach the internet, its name in
# the session network and its port
EGRESS_NET="pi-docker-egress"
PROXY_ALIAS="pi-proxy"
PROXY_PORT="8888"
