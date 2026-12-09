# shellcheck shell=bash
#
# The state folder: pi's login, settings and sessions on the host, shared
# by every project, and its review before and after every session.

state_tool() {
	# Run the state review of the gate image on pi's state folder, without a
	# network. Only "revert" may write to the folder; $2 names its
	# quarantine folder.
	local command="$1" readonly=ro args=(--agent /state --store /store)
	[ "$command" != revert ] || readonly=""
	[ -z "${2:-}" ] || args+=(--quarantine "/quarantine/$2")
	mkdir -p "$STATE_STORE" "$QUARANTINE_DIR"
	"$ENGINE" run --rm --network none --read-only --cap-drop ALL \
		--security-opt no-new-privileges --pids-limit 64 --memory 256m \
		${USER_ARGS[@]+"${USER_ARGS[@]}"} \
		--tmpfs /tmp:rw,nosuid,nodev,size=16m \
		--mount "$(bind_mount "$STATE_DIR/agent" /state "$readonly")" \
		--mount "$(bind_mount "$STATE_STORE" /store)" \
		--mount "$(bind_mount "$QUARANTINE_DIR" /quarantine)" \
		--entrypoint python "$GATE_IMAGE" -m pi_gate.state "$command" "${args[@]}"
}

review_state() {
	# Compare pi's state folder with the state you accepted: logins,
	# instructions, extensions, skills, packages and settings that load code.
	# Every later session of every project would load them, so changes are
	# undone unless you keep them. $1 says when: "start" or "end".
	local changes item reason stamp
	changes="$(state_tool scan)" || die "could not review $STATE_DIR"
	[ -n "$changes" ] || return 0
	if [ "$1" = start ]; then
		printf '%s pi'\''s state folder changed since the last pi-docker session\n' "$(paint 2 "31;1" "!")" >&2
	else
		printf '%s pi'\''s state folder changed during the session\n' "$(paint 2 "31;1" "!")" >&2
	fi
	printf '%s\n' "$changes" | while IFS=$'\t' read -r item reason; do
		printf '  %s %s\n' "$(paint 2 "31;1" "$item")" "$reason" >&2
	done
	printf '  Later sessions of every project would load these, and the proxy\n  would trust such logins.\n' >&2
	if ask "  Keep them? Only if you made these changes yourself."; then
		state_tool accept
		return 0
	fi

	# Undo them: settings come back, files move out, logins stay refused
	stamp="$(date +%Y%m%d-%H%M%S)-$(random_id)"
	state_tool revert "$stamp"
	printf '  %s undone; files moved to %s, new logins refused (pi-docker --login\n    to log in again)\n' "$(paint 2 32 "✓")" "${QUARANTINE_DIR/#"$HOME"/$TILDE}/$stamp" >&2
}

prepare_state_dir() {
	# Create pi's state folder (login, settings, sessions). Each project sees
	# only its own sessions; the folder name is the one pi derives from the
	# working directory.
	local part
	mkdir -p "$STATE_DIR/agent"
	chmod 700 "$STATE_DIR"
	STATE_DIR="$(cd "$STATE_DIR" && pwd -P)"
	SESSION_SLUG="--$(printf '%s' "${WORKDIR#/}" | sed 's#[/\\:]#-#g')--"
	for part in agent agent/sessions "agent/sessions/$SESSION_SLUG"; do
		[ ! -L "$STATE_DIR/$part" ] || die "$STATE_DIR/$part is a symlink, which would mount its target; remove it"
	done
	mkdir -p "$STATE_DIR/agent/sessions/$SESSION_SLUG"
}
