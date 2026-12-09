# shellcheck shell=bash
#
# Path checks: resolve symlinks and refuse folders the agent could use to
# run code on the host, such as credentials, shell startup files and the
# host pi configuration.

resolve_path() {
	# Print the absolute path of $1 with every symlink resolved. Trailing
	# parts that do not exist yet are kept as they are.
	local path="$1" rest="" target dir hops=0
	case "$path" in /*) ;; *) path="$(pwd -P)/$path" ;; esac

	# Walk up to the deepest part that exists
	while [ ! -e "$path" ] && [ ! -L "$path" ]; do
		rest="/${path##*/}$rest"
		path="${path%/*}"
		[ -n "$path" ] || path=/
	done

	# Follow the symlink of the last part; a dangling target starts over
	while [ -L "$path" ]; do
		hops=$((hops + 1))
		[ "$hops" -le 40 ] || die "too many symlinks: $1"
		target="$(readlink "$path")"
		case "$target" in /*) path="$target" ;; *) path="$(dirname "$path")/$target" ;; esac
	done
	if [ ! -e "$path" ]; then
		printf '%s%s' "$(resolve_path "$path")" "$rest"
		return 0
	fi

	# Resolve the folders above it
	if [ -d "$path" ]; then
		path="$(cd -P "$path" && pwd -P)"
	else
		dir="$(cd -P "$(dirname "$path")" && pwd -P)"
		path="${dir%/}/$(basename "$path")"
	fi
	path="${path%/}$rest"
	printf '%s' "${path:-/}"
}

within() {
	# Succeed when the path $1 is $2 or lies below it
	[ "$2" = / ] || [ "$1" = "$2" ] || case "$1" in "$2"/*) return 0 ;; *) return 1 ;; esac
}

protected_paths() {
	# Print the host paths the agent must never write to: credentials, shell
	# startup files, autostart folders, the configuration of pi on the host,
	# and pi-docker's own state and settings. Folders and files that the host
	# pi configuration links to count too, such as skills kept in a notes
	# repository.
	local name link
	for name in .ssh .gnupg .aws .azure .kube .docker .netrc .gitconfig .git-credentials \
		.config/git .config/gh .config/gcloud .pi .agents .pi-docker .zshrc .zshenv .zprofile \
		.zlogin .bashrc .bash_profile .bash_login .profile .config/fish .local/bin bin \
		Library/LaunchAgents .config/autostart .config/systemd; do
		printf '%s\n' "$HOME/$name"
	done
	printf '%s\n' "$STATE_DIR" "$CONFIG_DIR" "$STATE_ROOT" "$LOG_DIR"
	find "$HOME/.pi" "$HOME/.agents" -maxdepth 3 -type l 2>/dev/null | while IFS= read -r link; do
		resolve_path "$link"
		printf '\n'
	done || true
}

load_protected_paths() {
	# Resolve the protected paths once per session into PROTECTED_REAL and
	# the same list in lower case into PROTECTED_LOWER, because resolving
	# them costs many processes. Call it outside a subshell, or the lists
	# are lost again.
	local entry
	[ -z "${PROTECTED_REAL+x}" ] || return 0
	PROTECTED_REAL=""
	while IFS= read -r entry; do
		PROTECTED_REAL+="$(resolve_path "$entry")"$'\n'
	done < <(protected_paths)
	PROTECTED_LOWER="$(lower "$PROTECTED_REAL")"$'\n'
}

protected_clash() {
	# Print the protected path that the resolved path $1 is, lies in or holds,
	# and fail when there is none. Case is ignored, as on macOS and Windows.
	local path real lreal
	path="$(lower "$1")"
	while IFS= read -r real && IFS= read -r lreal <&3; do
		if within "$path" "$lreal" || within "$lreal" "$path"; then
			printf '%s' "$real"
			return 0
		fi
	done < <(printf '%s' "$PROTECTED_REAL") 3< <(printf '%s' "$PROTECTED_LOWER")
	return 1
}

holds_home() {
	# Succeed when the resolved path $1 is your home folder or a folder above it
	within "$(lower "$(resolve_path "$HOME")")" "$(lower "$1")"
}

check_workspace() {
	# Refuse working directories that would expose too much or clash
	local cwd="$1" clash
	load_protected_paths
	[ "$cwd" != "/" ] || die "refusing to mount /; cd into a project first"
	if holds_home "$cwd"; then
		die "refusing to mount your home directory or a folder above it; cd into a project first"
	fi
	if clash="$(protected_clash "$cwd")"; then
		die "refusing to mount $cwd: it touches $clash, which the agent could use to run code on your host"
	fi
	case "$(container_path "$cwd")" in
	/bin | /bin/* | /dev | /dev/* | /etc | /etc/* | /lib | /lib/* | /proc | /proc/* | \
		/sbin | /sbin/* | /sys | /sys/* | /usr | /usr/* | "$CONTAINER_HOME" | "$CONTAINER_HOME"/.pi*)
		die "the working directory clashes with a container path: $cwd"
		;;
	esac
}
