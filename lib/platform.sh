# shellcheck shell=bash
#
# The container engine and the host platform: which engine runs, how
# host paths look to it, and small helpers that differ between systems.

detect_engine() {
	# Pick docker or podman, honouring PI_DOCKER_ENGINE
	if [ -n "${PI_DOCKER_ENGINE:-}" ]; then
		printf '%s' "$PI_DOCKER_ENGINE"
	elif command -v docker >/dev/null 2>&1; then
		printf 'docker'
	elif command -v podman >/dev/null 2>&1; then
		printf 'podman'
	else
		die "neither docker nor podman found in PATH"
	fi
}

is_podman() {
	# Succeed when the engine is Podman, also when it hides behind "docker"
	"$ENGINE" --version 2>/dev/null | grep -qi podman
}

is_windows_shell() {
	# Succeed under Git Bash, MSYS2 or Cygwin
	case "$(uname -s)" in
	MINGW* | MSYS* | CYGWIN*) return 0 ;;
	*) return 1 ;;
	esac
}

host_path() {
	# Print the path the engine understands for a host path
	if is_windows_shell; then
		cygpath -m "$1"
	else
		printf '%s' "$1"
	fi
}

container_path() {
	# Print the container path for an absolute host path (C:/x -> /c/x)
	local path
	path="$(host_path "$1")"
	case "$path" in
	[A-Za-z]:*)
		local drive rest
		drive="$(printf '%s' "${path%%:*}" | tr '[:upper:]' '[:lower:]')"
		rest="${path#*:}"
		printf '/%s%s' "$drive" "${rest%/}"
		;;
	*) printf '%s' "$path" ;;
	esac
}

bind_mount() {
	# Print a --mount value from a host path and a container path; a third
	# argument makes the mount read-only
	local src dst
	src="$(host_path "$1")"
	dst="$2"
	case "$src$dst" in *,*) die "paths with commas cannot be mounted: $1" ;; esac
	printf 'type=bind,src=%s,dst=%s%s' "$src" "$dst" "${3:+,readonly}"
}

lower() {
	# Print $1 in lower case, for comparing paths on case-insensitive file
	# systems
	printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

hash_text() {
	# Print the SHA-256 of stdin
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum | cut -d' ' -f1
	else
		shasum -a 256 | cut -d' ' -f1
	fi
}

random_id() {
	# Print eight random hex characters
	od -An -N4 -tx1 /dev/urandom | tr -d ' \n'
}

host_tz() {
	# Print the host's UTC offset as a POSIX TZ value, so the proxy logs local
	# times without time zone data (+0100 -> UTC-01:00)
	local offset sign
	offset="$(date +%z)"
	case "$offset" in -*) sign="+" ;; *) sign="-" ;; esac
	printf 'UTC%s%s:%s' "$sign" "${offset:1:2}" "${offset:3:2}"
}

clock() {
	# Print the time in seconds with decimals, or nothing without perl
	perl -MTime::HiRes=time -e 'printf "%.2f", time' 2>/dev/null || true
}

elapsed() {
	# Print the seconds between the clock readings $1 and $2, or nothing
	[ -n "$1" ] && [ -n "$2" ] || return 0
	awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2fs", b - a }'
}
