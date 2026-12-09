# shellcheck shell=bash
#
# The session: prepare everything, run pi in the container and review what
# it changed. main is the only entry point.

choose_user() {
	# Choose the user. Podman maps the host user with keep-id. Docker on Linux
	# and macOS runs as the host UID so files in the workspace keep their
	# owner. Docker Desktop on Windows uses the image user.
	USER_ARGS=()
	TMPFS_UID="$IMAGE_UID"
	TMPFS_GID="$IMAGE_GID"
	if [ -n "${PI_DOCKER_USER:-}" ]; then
		USER_ARGS=(--user "$PI_DOCKER_USER")
		TMPFS_UID="${PI_DOCKER_USER%%:*}"
		case "$PI_DOCKER_USER" in *:*) TMPFS_GID="${PI_DOCKER_USER#*:}" ;; esac
	elif is_podman; then
		USER_ARGS=(--userns=keep-id)
		TMPFS_UID="$(id -u)"
		TMPFS_GID="$(id -g)"
	elif ! is_windows_shell; then
		TMPFS_UID="$(id -u)"
		TMPFS_GID="$(id -g)"
		USER_ARGS=(--user "$TMPFS_UID:$TMPFS_GID")
	fi
}

pass_git_identity() {
	# Pass the host git identity, so commits are attributed correctly
	local name mail
	command -v git >/dev/null 2>&1 || return 0
	name="$(git config --get user.name 2>/dev/null || true)"
	mail="$(git config --get user.email 2>/dev/null || true)"
	if [ -n "$name" ]; then
		export GIT_AUTHOR_NAME="$name" GIT_COMMITTER_NAME="$name"
		EXTRA_ARGS+=(--env GIT_AUTHOR_NAME --env GIT_COMMITTER_NAME)
	fi
	if [ -n "$mail" ]; then
		export GIT_AUTHOR_EMAIL="$mail" GIT_COMMITTER_EMAIL="$mail"
		EXTRA_ARGS+=(--env GIT_AUTHOR_EMAIL --env GIT_COMMITTER_EMAIL)
	fi
}

add_session_options() {
	# Add the OAuth ports of a login run, the CPU limit, the terminal and the
	# shell mode to the run arguments
	local port

	# Publish the OAuth callback ports on the host loopback only
	if [ "$LOGIN" -eq 1 ]; then
		for port in $OAUTH_PORTS; do
			EXTRA_ARGS+=(--publish "127.0.0.1:$port:$port")
		done
		EXTRA_ARGS+=(--env PI_OAUTH_CALLBACK_HOST=0.0.0.0)
	fi

	# Optional limits and interactive mode
	[ -z "$CPUS" ] || EXTRA_ARGS+=(--cpus "$CPUS")
	if [ -t 0 ] && [ -t 1 ]; then
		EXTRA_ARGS+=(--interactive --tty)
	else
		EXTRA_ARGS+=(--interactive)
	fi
	[ "$SHELL_MODE" -eq 0 ] || EXTRA_ARGS+=(--entrypoint bash)
}

route_through_proxy() {
	# Wait for the egress proxy of the level and send pi's traffic through it
	local arg
	[ "$LEVEL" -ge 1 ] || return 0
	wait_for_proxy
	while IFS= read -r arg; do
		EXTRA_ARGS+=("$arg")
	done < <(proxy_env_args)
}

run_agent() {
	# Run the container with pi's arguments. The wrapper waits for it, so
	# the exit trap can remove the proxy afterwards. Sets STATUS.
	STATUS=0
	"$ENGINE" run --rm \
		--init \
		--hostname pi-docker \
		--cap-drop ALL \
		--security-opt no-new-privileges \
		--read-only \
		--memory "$MEMORY" \
		--pids-limit "$PIDS" \
		--tmpfs "/tmp:rw,exec,nosuid,nodev,size=1g" \
		--tmpfs "$CONTAINER_HOME:rw,exec,nosuid,nodev,size=2g,mode=0700,uid=$TMPFS_UID,gid=$TMPFS_GID" \
		--mount "$(bind_mount "$STATE_DIR" "$CONTAINER_HOME/.pi")" \
		--tmpfs "$CONTAINER_HOME/.pi/agent/sessions:rw,nosuid,nodev,size=1m,mode=0700,uid=$TMPFS_UID,gid=$TMPFS_GID" \
		--mount "$(bind_mount "$STATE_DIR/agent/sessions/$SESSION_SLUG" "$CONTAINER_HOME/.pi/agent/sessions/$SESSION_SLUG")" \
		--mount "$(bind_mount "$CWD" "$WORKDIR")" \
		--workdir "$WORKDIR" \
		--env TERM \
		--env COLORTERM \
		--env TERM_PROGRAM \
		--env TERM_PROGRAM_VERSION \
		${USER_ARGS[@]+"${USER_ARGS[@]}"} \
		"${EXTRA_ARGS[@]}" \
		"$IMAGE" ${PI_ARGS[@]+"${PI_ARGS[@]}"} || STATUS=$?
}

main() {
	# Run one pi-docker session from the command line $@
	# Read and check the options
	step "starting"
	ENGINE="$(detect_engine)"
	parse_args "$@"
	check_options
	choose_user
	check_images
	step "options and images checked"
	refresh_latest_cache

	# Check the working directory and prepare pi's state folder
	CWD="$(pwd -P)"
	check_workspace "$CWD"
	WORKDIR="$(container_path "$CWD")"
	prepare_state_dir
	step "workspace checked"

	# Check what changed in pi's state folder since the last session. The gate
	# reads the login at its start, so this comes before the proxy starts.
	review_state start
	step "state review done"
	prepare_forges
	[ "$LEVEL" -lt 1 ] || start_proxy
	[ "$LEVEL" -lt 1 ] || step "proxy starting"

	# Protect the git metadata and check what changed in it since the last
	# session, while the proxy boots
	protect_git
	review_git start
	step "git review done"

	# Collect the run arguments; Git Bash would rewrite container paths into
	# Windows paths
	pass_git_identity
	add_forge_env
	add_session_options
	add_update_notice
	add_config_mounts
	if is_windows_shell; then
		export MSYS_NO_PATHCONV=1
	fi
	step "mounts and options collected"
	route_through_proxy
	[ "$LEVEL" -lt 1 ] || step "proxy ready"
	step "launching pi"

	# Run pi, then check what the session changed. A login run trusts the
	# login it made.
	run_agent
	review_git end
	[ "$LOGIN" -eq 0 ] || state_tool trust-login
	review_state end
	notify_update
	exit "$STATUS"
}
