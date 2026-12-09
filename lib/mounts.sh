# shellcheck shell=bash
#
# Extra mounts: --mount-ro, --mount-rw, --mount-rw-unsafe and the mounts file.

refuse_rw_mount() {
	# Refuse writable mounts the agent could use to run code on your host: your
	# home folder or a folder above it, credentials, shell startup files,
	# pi-docker's own files, and git metadata. $1 must be resolved. With "unsafe"
	# as $2 only the home folder check applies: the caller accepts the risk.
	local path="$1" clash
	load_protected_paths
	if holds_home "$path"; then
		die "refusing a writable mount of $path: it holds your home folder"
	fi
	[ "${2:-}" != unsafe ] || return 0
	if clash="$(protected_clash "$path")"; then
		die "refusing a writable mount of $path: it touches $clash, which the agent could use to run code on your host"
	fi
	case "$(lower "$path")" in
	*/.git | */.git/*)
		die "refusing a writable mount of $path: git metadata can make git on your host run code"
		;;
	esac
	if [ -d "$path" ] && [ -n "$(find "$path" -name .git -print 2>/dev/null | head -n 1)" ]; then
		die "refusing a writable mount of $path: it holds a git repository, whose metadata can make git on your host run code"
	fi
}

add_mount() {
	# Mount a file or folder at the same path in the container: read-only,
	# read-write when it is "rw", or read-write without the code-execution
	# checks when it is "rw!". The source has its
	# symlinks resolved, so the checks see what is really mounted.
	local path src dir mode="${2:-ro}"
	src="$(resolve_path "$1")"
	if [ "$1" = / ]; then
		path=/
	else
		dir="$(cd "$(dirname "$1")" && pwd -P)"
		path="${dir%/}/$(basename "$1")"
	fi
	if [ "$mode" = rw ] || [ "$mode" = rw! ]; then
		if [ "$mode" = rw! ]; then
			refuse_rw_mount "$src" unsafe
		else
			refuse_rw_mount "$src"
		fi
		EXTRA_ARGS+=(--mount "$(bind_mount "$src" "$(container_path "$path")")")
	else
		EXTRA_ARGS+=(--mount "$(bind_mount "$src" "$(container_path "$path")" ro)")
	fi
}

add_config_mounts() {
	# Mount every path of the mounts file. A line is an optional "ro" or "rw"
	# and a path; ~ is your home folder and {project} the name of the current
	# folder. Comments and missing paths are skipped, the latter with a note.
	local file="$CONFIG_DIR/mounts.txt" line mode path project
	[ -f "$file" ] || return 0
	project="$(basename "$CWD")"
	while IFS= read -r line; do
		line="$(printf '%s' "${line%%#*}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
		[ -n "$line" ] || continue

		# Split the mode from the path
		mode=ro
		case "$line" in
		"ro "*) line="${line#ro }" ;;
		"rw "*) mode=rw; line="${line#rw }" ;;
		"rw! "*) mode=rw!; line="${line#rw! }" ;;
		esac
		line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//')"

		# Expand ~ and {project}
		case "$line" in
		"$TILDE") path="$HOME" ;;
		"$TILDE"/*) path="$HOME/${line#"$TILDE"/}" ;;
		*) path="$line" ;;
		esac
		path="${path//\{project\}/$project}"
		if [ -e "$path" ]; then
			add_mount "$path" "$mode"
		else
			printf 'pi-docker: mounts.txt: no such path, skipped: %s\n' "$path" >&2
		fi
	done <"$file"
}
