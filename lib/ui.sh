# shellcheck shell=bash
#
# Messages on the terminal: errors, colours, questions and lists.

die() {
	# Print an error message and exit
	printf 'pi-docker: %s\n' "$*" >&2
	exit 1
}

paint() {
	# Print $3 in the ANSI style $2 when stream $1 (1 or 2) is a terminal
	# and NO_COLOR is not set, and plain otherwise
	local on="$COLOR_OUT"
	[ "$1" != 2 ] || on="$COLOR_ERR"
	if [ "$on" = 1 ]; then
		printf '\033[%sm%s\033[0m' "$2" "$3"
	else
		printf '%s' "$3"
	fi
}

ask() {
	# Ask a yes or no question on the terminal; without one the answer is no
	local answer
	[ -t 0 ] && [ -t 2 ] || return 1
	printf '%s [y/N] ' "$1" >&2
	read -r answer || return 1
	case "$answer" in y | Y | yes | Yes | YES) return 0 ;; *) return 1 ;; esac
}

list_group() {
	# Print one group of the host list: a heading, a note in grey, and the
	# hosts from stdin in a colour, or "none"
	local heading="$1" note="$2" colour="$3" host found=0
	printf '%s' "$(paint 1 1 "$heading")"
	[ -z "$note" ] || printf ' %s' "$(paint 1 2 "$note")"
	printf '\n'
	while IFS= read -r host; do
		[ -n "$host" ] || continue
		printf '  %s %s\n' "$(paint 1 "$colour" "●")" "$(paint 1 "$colour;1" "$host")"
		found=1
	done
	[ "$found" -eq 1 ] || printf '  %s\n' "$(paint 1 2 "none")"
}

step() {
	# Print one progress line: what is done and the seconds since the first
	# line. Silent when PI_DOCKER_QUIET is 1 or stderr is not a terminal.
	local now
	[ "$QUIET" != 1 ] && [ -t 2 ] || return 0
	now="$(clock)"
	[ -n "${STEP_START:-}" ] || STEP_START="$now"
	printf '%s %s %s\n' "$(paint 2 36 "->")" "$1" \
		"$(paint 2 2 "($(elapsed "$STEP_START" "$now"))")" >&2
}
