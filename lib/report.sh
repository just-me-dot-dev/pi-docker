# shellcheck shell=bash
#
# The report after a level 2 or 3 session, read from the gate's log.

# shellcheck disable=SC2329 # Invoked by the exit trap
warn_unused_hosts() {
	# After a level 2 or 3 session, name the hosts given with --allow that
	# pi never contacted, which is how a typo shows up
	local host unused="" log="$LOG_DIR/${LOG_FILE:-}"
	[ -n "${LOG_FILE:-}" ] && [ -f "$log" ] || return 0
	for host in $ALLOW; do
		host="$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')"
		grep -qF "\"host\": \"$host\"" "$log" || unused="$unused $host"
	done
	[ -z "$unused" ] && return 0
	printf '%s %s%s\n' "$(paint 2 33 "!")" "allowed but never used:" "$(paint 2 "33;1" "$unused")" >&2
}

# shellcheck disable=SC2329 # Invoked by the exit trap
report_flagged() {
	# After a level 3 session, show the pages pi-guard blocked and the
	# sentence it objected to. The agent only learns that a page was blocked,
	# so an injection cannot reach it through the refusal.
	local log="$LOG_DIR/${LOG_FILE:-}" line url excerpt
	[ -n "${LOG_FILE:-}" ] && [ -f "$log" ] || return 0
	grep '"action": "flagged"' "$log" | while IFS= read -r line; do
		url="$(printf '%s' "$line" | sed -nE 's/.*"url": "(([^"\\]|\\.)*)".*/\1/p')"
		excerpt="$(printf '%s' "$line" | sed -nE 's/.*"excerpt": "(([^"\\]|\\.)*)".*/\1/p')"
		printf '%s pi-guard blocked %s\n    "%s"\n' "$(paint 2 33 "!")" "$(paint 2 "33;1" "$url")" "$excerpt" >&2
	done || true
}
