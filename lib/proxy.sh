# shellcheck shell=bash
#
# The egress proxy of a session: a network without a route outside for pi,
# and a proxy that is its only way out (tinyproxy at level 1, the gate at
# levels 2 and 3).

guard_enabled() {
	# Succeed when this session runs pi-guard: level 3 and not turned off
	[ "$LEVEL" -ge 3 ] && [ "$GUARD" = 1 ]
}

ensure_egress_network() {
	# Create the shared network the proxies use to reach the internet. Two
	# sessions may race here, so a failed create is checked once more.
	"$ENGINE" network inspect "$EGRESS_NET" >/dev/null 2>&1 && return 0
	"$ENGINE" network create --label pi-docker.egress=1 "$EGRESS_NET" >/dev/null 2>&1 ||
		"$ENGINE" network inspect "$EGRESS_NET" >/dev/null 2>&1 ||
		die "could not create the network $EGRESS_NET"
}

start_proxy() {
	# Start the egress proxy of this session without waiting for it, so it
	# boots while the wrapper does its other checks. pi gets an internal
	# network without a route outside; the proxy is the only member that also
	# sits in the egress network. Call wait_for_proxy before pi runs.
	SESSION="$(random_id)"
	SESSION_NET="pi-docker-$SESSION"
	PROXY="pi-docker-proxy-$SESSION"
	RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pi-docker.XXXXXX")"
	RUN_DIR="$(cd "$RUN_DIR" && pwd -P)"
	# Clean up on exit and also when a signal or a closed pipe ends the wrapper
	trap stop_proxy EXIT
	trap 'exit 130' INT TERM HUP PIPE

	# Create the networks and the proxy of the level, then join it to the
	# session network
	ensure_egress_network
	"$ENGINE" network create --internal --label "pi-docker.session=$SESSION" \
		--label "pi-docker.home=$STATE_DIR" "$SESSION_NET" >/dev/null
	if [ "$LEVEL" -eq 1 ]; then
		create_tinyproxy
	else
		create_gate
	fi
	"$ENGINE" network connect --alias "$PROXY_ALIAS" "$SESSION_NET" "$PROXY"
	"$ENGINE" start "$PROXY" >/dev/null
}

proxy_base_args() {
	# Print the hardening arguments every proxy container gets, one per line
	printf '%s\n' --name "$PROXY" --label "pi-docker.session=$SESSION" \
		--label "pi-docker.home=$STATE_DIR" --network "$EGRESS_NET" --cap-drop ALL --security-opt no-new-privileges \
		--read-only --pids-limit 128
}

write_tinyproxy_allow() {
	# Write the tinyproxy allow file: one anchored regex per host
	local host
	allowed_hosts | while read -r host; do
		printf '^%s$\n' "$(printf '%s' "$host" | sed 's/\./\\./g')"
	done >"$1"
}

create_tinyproxy() {
	# Create the level 1 proxy: tinyproxy with the allow list, nothing is
	# decrypted
	local args=()
	while IFS= read -r arg; do args+=("$arg"); done < <(proxy_base_args)
	write_tinyproxy_allow "$RUN_DIR/allow"
	chmod 755 "$RUN_DIR"
	chmod 644 "$RUN_DIR/allow"
	"$ENGINE" create "${args[@]}" --memory 256m \
		--mount "$(bind_mount "$RUN_DIR" /etc/pi-docker ro)" \
		"$PROXY_IMAGE" >/dev/null
}

create_gate() {
	# Create the level 2 or 3 proxy: mitmproxy with the pi-gate addon. Its CA
	# is created for this session only and its key never leaves the proxy.
	local args=() name auth image="$GATE_IMAGE" guard_dir="" memory=512m forge_env=()
	while IFS= read -r arg; do args+=("$arg"); done < <(proxy_base_args)
	ensure_allow_file
	mkdir -p "$RUN_DIR/ca" "$LOG_DIR"
	LOG_FILE="$(date +%Y%m%d-%H%M%S)-$SESSION.jsonl"

	# Level 3 with pi-guard runs the larger image; the classifier needs
	# memory for its model
	if guard_enabled; then
		image="$GUARD_IMAGE"
		guard_dir=/opt/pi-gate/model
		memory=2g
	fi

	# Your login, read once at the start to learn your own credentials, as
	# far as you accepted them. The gate adds tokens of your refreshes to
	# the accepted ones. A symlink is not mounted.
	auth="$STATE_DIR/agent/auth.json"
	if [ -f "$auth" ] && [ ! -L "$auth" ]; then
		args+=(--mount "$(bind_mount "$auth" /etc/pi-gate/auth.json ro)")
	fi
	mkdir -p "$STATE_STORE"
	args+=(--mount "$(bind_mount "$STATE_STORE" /var/lib/pi-gate)")
	args+=(--env PI_GATE_KNOWN=/var/lib/pi-gate/credentials.sha256)

	# The forges file sits in the config folder, which is mounted read-only
	forges_active && forge_env=(--env "PI_GATE_FORGES_FILE=/etc/pi-gate/allow/forges.toml")

	# Variables passed with --env are your credentials too
	for name in $PASSED_ENVS; do args+=(--env "$name"); done

	"$ENGINE" create "${args[@]}" --memory "$memory" \
		${USER_ARGS[@]+"${USER_ARGS[@]}"} \
		--tmpfs "/tmp:rw,nosuid,nodev,size=64m" \
		--mount "$(bind_mount "$RUN_DIR/ca" /run/pi-gate/ca)" \
		--mount "$(bind_mount "$CONFIG_DIR" /etc/pi-gate/allow ro)" \
		--mount "$(bind_mount "$LOG_DIR" /var/log/pi-gate)" \
		--mount "$(bind_mount "$REPO_DIR/proxy/providers.txt" /etc/pi-gate/providers.txt ro)" \
		--env "PI_GATE_LEVEL=$LEVEL" \
		--env "PI_GATE_PROVIDERS=$PROVIDERS" \
		--env "PI_GATE_ALLOW=$ALLOW" \
		--env "PI_GATE_ALLOW_FILE_HINT=$ALLOW_FILE_SHORT" \
		${forge_env[@]+"${forge_env[@]}"} \
		--env "PI_GATE_DLP=$DLP" \
		--env "PI_GATE_CREDENTIAL_ENVS=$PASSED_ENVS" \
		--env "PI_GATE_LOG=/var/log/pi-gate/$LOG_FILE" \
		--env "PI_GATE_TRUST=$TRUST" \
		--env "TZ=$(host_tz)" \
		--env "PI_GATE_GUARD_DIR=$guard_dir" \
		--env "PI_GATE_GUARD_THRESHOLD=$GUARD_THRESHOLD" \
		--env "PI_GATE_WEB_BUDGET=$WEB_BUDGET" \
		"$image" >/dev/null
}

wait_for_proxy() {
	# Wait until the proxy of the level is ready. The level 1 proxy needs no
	# wait; the gate does, see wait_for_ca.
	[ "$LEVEL" -ge 2 ] || return 0
	wait_for_ca
}

wait_for_ca() {
	# Wait until the gate has written its CA certificate and its first log
	# line, which it does only once its checks are loaded. Without them
	# mitmproxy would be an open proxy.
	local tries=0
	while [ ! -s "$RUN_DIR/ca/mitmproxy-ca-cert.pem" ] || [ ! -s "$LOG_DIR/$LOG_FILE" ]; do
		tries=$((tries + 1))
		if [ "$tries" -gt 100 ] || [ "$("$ENGINE" inspect -f '{{.State.Running}}' "$PROXY")" != true ]; then
			"$ENGINE" logs "$PROXY" >&2 || true
			die "the level $LEVEL proxy did not start"
		fi
		sleep 0.1
	done
}

# shellcheck disable=SC2329 # Invoked by the exit trap
stop_proxy() {
	# Remove the proxy, the session network and the run directory
	[ -n "${SESSION:-}" ] || return 0
	if [ "$LEVEL" -ge 2 ]; then
		warn_unused_hosts
		report_flagged
	fi
	"$ENGINE" rm --force "$PROXY" >/dev/null 2>&1 || true
	"$ENGINE" network rm "$SESSION_NET" >/dev/null 2>&1 || true
	rm -rf "$RUN_DIR"
}

proxy_env_args() {
	# Print the run arguments that send pi's traffic through the proxy, one
	# per line. Both spellings are set, because curl only reads lower case
	# http_proxy and Node only uses them with NODE_USE_ENV_PROXY.
	local url="http://$PROXY_ALIAS:$PROXY_PORT" name
	printf '%s\n' --network "$SESSION_NET"
	for name in HTTP_PROXY HTTPS_PROXY http_proxy https_proxy; do
		printf '%s\n' --env "$name=$url"
	done
	printf '%s\n' --env "NO_PROXY=localhost,127.0.0.1" --env "no_proxy=localhost,127.0.0.1"
	printf '%s\n' --env "NODE_USE_ENV_PROXY=1"

	# Level 2 decrypts the traffic: trust only the CA of this session. It
	# replaces the system bundle, so no other certificate is accepted.
	[ "$LEVEL" -ge 2 ] || return 0
	local bundle=/etc/ssl/certs/ca-certificates.crt
	printf '%s\n' --mount "$(bind_mount "$RUN_DIR/ca/mitmproxy-ca-cert.pem" "$bundle" ro)"
	for name in NODE_EXTRA_CA_CERTS SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE \
		GIT_SSL_CAINFO PIP_CERT; do
		printf '%s\n' --env "$name=$bundle"
	done
}
