# shellcheck shell=bash
#
# Code forges (GitHub, Gitea): the file with the repositories pi may push to
# and the tokens the gate adds. The agent only gets placeholders.

forges_active() {
	# Succeed when this session uses the forges file: it exists and the level
	# runs the gate
	[ -f "$FORGES_FILE" ] && [ "$LEVEL" -ge 2 ]
}

forge_tool() {
	# Run the forge command $1 of the gate image on the forges file, without
	# a network. The file is mounted read-only.
	"$ENGINE" run --rm --network none --read-only --cap-drop ALL \
		--security-opt no-new-privileges --pids-limit 64 --memory 128m \
		${USER_ARGS[@]+"${USER_ARGS[@]}"} \
		--mount "$(bind_mount "$FORGES_FILE" /forges.toml ro)" \
		--entrypoint python "$GATE_IMAGE" -m pi_gate.forge_cli "$1" --file /forges.toml
}

check_forges_file() {
	# Refuse a forges file that others can read or that is a symlink: it
	# holds tokens
	[ ! -L "$FORGES_FILE" ] || die "$FORGES_FILE_SHORT is a symlink; it must be a plain file"
	is_windows_shell && return 0
	[ -z "$(find "$FORGES_FILE" -maxdepth 0 \( -perm -040 -o -perm -020 -o -perm -010 -o -perm -004 -o -perm -002 -o -perm -001 \))" ] ||
		die "$FORGES_FILE_SHORT holds tokens and must not be readable by others: chmod 600 $FORGES_FILE_SHORT"
}

prepare_forges() {
	# Check the forges file before the proxy starts, and keep the
	# placeholders for the agent in FORGE_ENV, one NAME=value per line
	FORGE_ENV=""
	if [ -f "$FORGES_FILE" ] && [ "$LEVEL" -lt 2 ]; then
		printf 'pi-docker: %s is ignored below level 2\n' "$FORGES_FILE_SHORT" >&2
		return 0
	fi
	forges_active || return 0
	check_forges_file
	FORGE_ENV="$(forge_tool env)" || die "could not read $FORGES_FILE_SHORT"
}

add_forge_env() {
	# Give the agent's tools their placeholders: gh and gt need a token to
	# start, and the gate replaces it
	local line
	[ -n "$FORGE_ENV" ] || return 0
	while IFS= read -r line; do
		EXTRA_ARGS+=(--env "$line")
	done <<EOF_ENV
$FORGE_ENV
EOF_ENV
}

list_forges() {
	# Show the forges pi may push to, one per line
	local lines host flavor repos
	forges_active || return 0
	lines="$(forge_tool list)" || die "could not read $FORGES_FILE_SHORT"
	printf '\n'
	printf '%s\n' "$lines" | while IFS=$'\t' read -r host flavor repos; do
		printf '%s (%s)\n' "$host" "$flavor: $repos"
	done | list_group "forges" "($FORGES_FILE_SHORT)" 35
}
