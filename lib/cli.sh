# shellcheck shell=bash
#
# The command line: help text and wrapper options.

usage() {
	cat <<'EOF'
Usage: pi-docker [wrapper options] [--] [pi arguments]

Runs pi in a hardened container with the current directory mounted.
Wrapper options must come first. Everything after them, or after "--",
is passed to pi unchanged.

Wrapper options:
  --build [args]     Build the images, passing [args] to "docker build"
  --update [args]    Update pi to the newest release, lock it and rebuild the
                     images, passing [args] to "docker build"
  --level N          Network level: 2 = the web is read-only, only your model
                     provider and --allow hosts take data, secrets are
                     masked (default);
                     3 = level 2 plus pi-guard reading every page;
                     1 = only the model provider, nothing decrypted;
                     0 = open network as in pi-docker v0.2
  --open-network     Same as --level 0
  --allow HOST       Let pi send data to HOST, not only read it (repeatable)
  --save             Also write the --allow hosts to the allow file
  --list             Show the hosts pi may send data to, then exit
  --trust HOST       Level 3: do not scan pages of HOST with pi-guard
                     (repeatable)
  --login            Publish the OAuth callback ports for this run; the run
                     uses an open network, because the browser must reach pi
  --shell            Start bash in the container instead of pi
  --mount-ro PATH    Mount PATH read-only at the same path (repeatable)
  --mount-rw PATH    Mount PATH read-write at the same path (repeatable)
                     (paths that are always mounted go in
                     ~/.config/pi-docker/mounts.txt, "ro" or "rw" first)
  --mount-rw-unsafe PATH
                     Like --mount-rw, but skip the checks for code the host
                     could run (extensions, git repositories). Home is still
                     refused. In mounts.txt: "rw!" first
  --env NAME         Pass the host variable NAME into the container (repeatable)
  --strict-git       Mount .git/config read-only too, so git inside the
                     container cannot write it (pull, push -u, remote add)
  --unsafe-git       Do not protect .git/hooks and do not check .git
  --help             Show this help

Environment:
  PI_DOCKER_IMAGE    Image tag (default: pi-docker:latest)
  PI_DOCKER_PROXY_IMAGE  Level 1 proxy image (default: pi-docker-proxy:latest)
  PI_DOCKER_GATE_IMAGE   Level 2 proxy image (default: pi-docker-gate:latest)
  PI_DOCKER_GUARD_IMAGE  Level 3 proxy image with pi-guard
                     (default: pi-docker-guard:latest)
  PI_DOCKER_LEVEL    Network level (default: 2)
  PI_DOCKER_DLP      What level 2 masks: keys, pii, network
                     (default: all three)
  PI_DOCKER_LOG_DIR  Where levels 2 and 3 write their decision logs
                     (default: ~/.local/state/pi-docker/logs)
  PI_DOCKER_UPDATE_CHECK  1 = ask at start when a newer pi exists, update
                     or launch; checked once a day on the host (default),
                     0 = off
  PI_DOCKER_QUIET    1 = no progress lines while pi starts (default: 0)
  PI_DOCKER_GUARD    1 = scan web content with pi-guard at level 3
                     (default), 0 = off and do not build its image
  PI_DOCKER_GUARD_THRESHOLD  Score from which pi-guard flags (default: 0.92)
  PI_DOCKER_WEB_BUDGET  Bytes of URLs and headers a level 2 or 3 session may
                     send to hosts that are not allowed (default: 512k)
  PI_DOCKER_PROVIDERS  Model providers to allow, from proxy/providers.txt
                     (default: anthropic)
  PI_DOCKER_ALLOW    Hosts pi may send data to, separated by spaces
  PI_DOCKER_CONFIG_DIR  Folder of the allow file (default: ~/.config/pi-docker)
  PI_DOCKER_TRUST    Hosts pi-guard skips, separated by spaces
  PI_DOCKER_HOME     Host directory mounted as ~/.pi (default: ~/.pi-docker)
  PI_DOCKER_ENGINE   docker or podman (default: auto-detect)
  PI_DOCKER_USER     Value for --user, overrides the auto-detection
  PI_DOCKER_MEMORY   Memory limit (default: 4g)
  PI_DOCKER_PIDS     Process limit (default: 1024)
  PI_DOCKER_CPUS     CPU limit (default: none)

The allow file, ~/.config/pi-docker/allow.txt, holds one host per line. At
levels 2 and 3, changes apply to running sessions at once.

The forges file, ~/.config/pi-docker/forges.toml (chmod 600), lists GitHub and
Gitea repositories pi may push branches to and open issues and pull requests
in, with git, gh and gt. The proxy adds the token; pi never sees it.

Examples:
  pi-docker --build
  pi-docker --login -- auth login anthropic
  PI_DOCKER_PROVIDERS="anthropic openrouter" pi-docker
  pi-docker -c
  pi-docker -- --help
EOF
}

parse_args() {
	# Read the wrapper options into globals. Everything after them, or after
	# "--", is kept in PI_ARGS for pi.
	LOGIN=0
	SHELL_MODE=0
	UNSAFE_GIT=0
	STRICT_GIT=0
	EXTRA_ARGS=()
	PASSED_ENVS=""
	ALLOW_FLAGS=""
	SAVE=0
	LIST=0
	while [ $# -gt 0 ]; do
		case "$1" in
		--build)
			shift
			build_image "$@"
			;;
		--update)
			shift
			update_pi "$@"
			;;
		--login) LOGIN=1 ;;
		--open-network) LEVEL=0 ;;
		--level)
			[ $# -ge 2 ] || die "--level needs a number"
			LEVEL="$2"
			shift
			;;
		--allow)
			[ $# -ge 2 ] || die "--allow needs a host"
			ALLOW="$ALLOW $2"
			ALLOW_FLAGS="$ALLOW_FLAGS $2"
			shift
			;;
		--save) SAVE=1 ;;
		--list) LIST=1 ;;
		--trust)
			[ $# -ge 2 ] || die "--trust needs a host"
			TRUST="$TRUST $2"
			shift
			;;
		--shell) SHELL_MODE=1 ;;
		--strict-git) STRICT_GIT=1 ;;
		--unsafe-git) UNSAFE_GIT=1 ;;
		--mount-ro)
			[ $# -ge 2 ] || die "--mount-ro needs a path"
			[ -e "$2" ] || die "no such path: $2"
			add_mount "$2" ro
			shift
			;;
		--mount-rw)
			[ $# -ge 2 ] || die "--mount-rw needs a path"
			refuse_rw_mount "$(resolve_path "$2")"
			[ -e "$2" ] || die "no such path: $2"
			add_mount "$2" rw
			shift
			;;
		--mount-rw-unsafe)
			[ $# -ge 2 ] || die "--mount-rw-unsafe needs a path"
			[ -e "$2" ] || die "no such path: $2"
			add_mount "$2" rw!
			shift
			;;
		--env)
			[ $# -ge 2 ] || die "--env needs a variable name"
			pass_env "$2"
			shift
			;;
		--help)
			usage
			exit 0
			;;
		--)
			shift
			break
			;;
		*) break ;;
		esac
		shift
	done
	PI_ARGS=("$@")
}

pass_env() {
	# Pass the host variable $1 into the container. An unset variable would
	# remove the image default, so it is skipped.
	case "$1" in
	"" | [0-9]* | *[!A-Za-z0-9_]*) die "invalid variable name: $1" ;;
	esac
	if [ -n "${!1+set}" ]; then
		EXTRA_ARGS+=(--env "$1")
		PASSED_ENVS="$PASSED_ENVS $1"
	else
		printf 'pi-docker: %s is not set on the host, not passing it\n' "$1" >&2
	fi
}

check_options() {
	# Check the network level and the hosts, run --save and --list, and
	# switch a login run to the open network
	local host
	case "$LEVEL" in
	0 | 1 | 2 | 3) ;;
	*) die "unknown level: $LEVEL (use 0, 1, 2 or 3)" ;;
	esac
	for host in $ALLOW $TRUST; do
		valid_host "$host" || die "invalid host: $host"
	done
	provider_hosts >/dev/null
	[ "$SAVE" -eq 0 ] || [ -n "$ALLOW_FLAGS" ] || die "--save needs --allow HOST"
	[ "$SAVE" -eq 0 ] || save_hosts
	if [ "$LIST" -eq 1 ]; then
		list_hosts
		exit 0
	fi
	if [ "$LOGIN" -eq 1 ] && [ "$LEVEL" -ne 0 ]; then
		printf 'pi-docker: --login runs with an open network, so the browser can reach pi\n' >&2
		LEVEL=0
	fi
}
