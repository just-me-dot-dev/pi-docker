# shellcheck shell=bash
#
# Updates of pi: tell when a newer release exists, and --update to install it.
# Both run on the host. The container never contacts a version service.

PI_PACKAGE="@earendil-works/pi-coding-agent"
LATEST_URL="https://registry.npmjs.org/@earendil-works%2fpi-coding-agent/latest"

pinned_version() {
	# Print the pi version the image is built with, from npm/package.json
	sed -n 's|.*"'"$PI_PACKAGE"'": *"\([^"]*\)".*|\1|p' \
		"$REPO_DIR/npm/package.json"
}

fetch_latest_version() {
	# Print the newest pi release from the npm registry. The request carries
	# nothing about you or your pi. Prints nothing when it fails.
	command -v curl >/dev/null 2>&1 || return 0
	curl -fsS --max-time 5 "$LATEST_URL" 2>/dev/null |
		grep -o '"version": *"[^"]*"' | head -n 1 | cut -d '"' -f 4
}

version_is_newer() {
	# Succeed when version $1 is newer than version $2 (plain x.y.z numbers)
	awk -v a="$1" -v b="$2" 'BEGIN {
		na = split(a, x, "."); nb = split(b, y, ".")
		for (i = 1; i <= 3; i++) {
			if (x[i] + 0 > y[i] + 0) exit 0
			if (x[i] + 0 < y[i] + 0) exit 1
		}
		exit 1
	}'
}

refresh_latest_cache() {
	# Ask the registry in the background and store the answer, so a session
	# never waits for the network. Runs at most once a day.
	local cache="$STATE_ROOT/latest-pi-version" found
	[ "${PI_DOCKER_UPDATE_CHECK:-1}" = 1 ] || return 0
	found="$(find "$cache" -mmin -1440 2>/dev/null || true)"
	[ -z "$found" ] || return 0
	(
		latest="$(fetch_latest_version)"
		[ -n "$latest" ] || exit 0
		mkdir -p "$STATE_ROOT"
		printf '%s\n' "$latest" >"$cache.$$" && mv "$cache.$$" "$cache"
	) >/dev/null 2>&1 &
}

update_notice() {
	# Print the one-line notice when the cached latest release is newer than
	# the image, and nothing otherwise
	local cache="$STATE_ROOT/latest-pi-version" latest pinned
	[ "${PI_DOCKER_UPDATE_CHECK:-1}" = 1 ] && [ -f "$cache" ] || return 0
	latest="$(head -n 1 "$cache")"
	pinned="$(pinned_version)"
	[ -n "$latest" ] && [ -n "$pinned" ] || return 0
	version_is_newer "$latest" "$pinned" || return 0
	printf 'pi %s is available, the image has %s. Update with: pi-docker --update\n' \
		"$latest" "$pinned"
}

notify_update() {
	# Repeat the notice on stderr after the session, where the terminal keeps
	# it. Only on a terminal, so scripts and pipes stay clean.
	local notice
	[ -t 2 ] || return 0
	notice="$(update_notice)"
	[ -z "$notice" ] || printf '%s %s\n' "$(paint 2 33 "pi-docker:")" "$notice" >&2
}

add_update_notice() {
	# Show the notice inside pi: hand it to the image's notice extension. Skipped
	# for the shell, and for pi subcommands, which do not take extensions.
	local notice
	[ "$SHELL_MODE" -eq 0 ] || return 0
	case "${PI_ARGS[0]:-}" in
	auth | install | remove | update | list | mcp) return 0 ;;
	esac
	notice="$(update_notice)"
	[ -n "$notice" ] || return 0
	EXTRA_ARGS+=(--env "PI_DOCKER_NOTICE=$notice")
	PI_ARGS=(--extension "$NOTICE_EXTENSION" ${PI_ARGS[@]+"${PI_ARGS[@]}"})
}

lock_packages() {
	# Rewrite npm/package-lock.json for the version in npm/package.json. Uses
	# npm from the host, or a throwaway container of the Node.js base image.
	local dir="$REPO_DIR/npm" image
	if command -v npm >/dev/null 2>&1; then
		(cd "$dir" && npm install --package-lock-only --omit=dev --ignore-scripts)
		return
	fi
	image="$(sed -n 's/^FROM \(node:[^ ]*\).*/\1/p' "$REPO_DIR/Dockerfile" | head -n 1)"
	[ -n "$image" ] || die "no npm on the host and no Node.js image in the Dockerfile"
	"$ENGINE" run --rm --entrypoint npm \
		--mount "$(bind_mount "$dir" /work)" --workdir /work \
		${USER_ARGS[@]+"${USER_ARGS[@]}"} "$image" \
		install --package-lock-only --omit=dev --ignore-scripts
}

update_pi() {
	# Move npm/package.json to the newest pi release, lock it and rebuild the
	# images; the arguments $@ go to "docker build". Restores the old files
	# when locking fails.
	local latest pinned dir="$REPO_DIR/npm"
	pinned="$(pinned_version)"
	[ -n "$pinned" ] || die "cannot read the pi version from npm/package.json"
	latest="$(fetch_latest_version)"
	[ -n "$latest" ] || die "cannot reach the npm registry to look up the newest pi"
	if ! version_is_newer "$latest" "$pinned"; then
		printf 'pi-docker: pi %s is the newest release, nothing to update\n' "$pinned"
		exit 0
	fi
	printf 'pi-docker: updating pi %s -> %s\n' "$pinned" "$latest"

	# Pin the new version and lock its dependency tree
	cp "$dir/package.json" "$dir/package.json.bak"
	cp "$dir/package-lock.json" "$dir/package-lock.json.bak"
	sed "s|\"$PI_PACKAGE\": *\"[^\"]*\"|\"$PI_PACKAGE\": \"$latest\"|" \
		"$dir/package.json.bak" >"$dir/package.json"
	if ! lock_packages; then
		mv "$dir/package.json.bak" "$dir/package.json"
		mv "$dir/package-lock.json.bak" "$dir/package-lock.json"
		die "locking pi $latest failed, the old version is restored"
	fi
	rm -f "$dir/package.json.bak" "$dir/package-lock.json.bak"
	rm -f "$STATE_ROOT/latest-pi-version"

	# Rebuild with the new version
	build_image "$@"
}
