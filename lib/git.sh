# shellcheck shell=bash
#
# Git protection: mount the project's git metadata so the agent cannot make
# git on the host run code, and review what changed in it before and after
# every session.

protect_git() {
	# Mount the project's git metadata so the agent cannot make git on the
	# host run code: .git becomes a mount point that cannot be renamed or
	# replaced, hooks are read-only (config too with --strict-git, otherwise
	# it is reviewed when the session ends), and a .git file of a worktree
	# or submodule is read-only. Symlinks are refused, because the engine
	# would mount whatever they point to.
	local git="$CWD/.git" part
	PROTECTED_GIT=""
	[ "$UNSAFE_GIT" -eq 0 ] || return 0
	if [ -L "$git" ]; then
		die "$git is a symlink; pi-docker does not mount it. Use the real folder or start with --unsafe-git"
	fi
	if [ -f "$git" ]; then
		EXTRA_ARGS+=(--mount "$(bind_mount "$git" "$WORKDIR/.git" ro)")
		return 0
	fi
	[ -d "$git" ] || return 0
	for part in hooks config; do
		if [ -L "$git/$part" ]; then
			die "$git/$part is a symlink, which would mount $(readlink "$git/$part") into the container; remove it"
		fi
	done
	[ ! -e "$git/hooks" ] || [ -d "$git/hooks" ] || die "$git/hooks is not a folder; remove it"
	mkdir -p "$git/hooks"
	PROTECTED_GIT="$git"
	EXTRA_ARGS+=(--mount "$(bind_mount "$git" "$WORKDIR/.git")")
	EXTRA_ARGS+=(--mount "$(bind_mount "$git/hooks" "$WORKDIR/.git/hooks" ro)")
	if [ "$STRICT_GIT" -eq 1 ] && [ -f "$git/config" ]; then
		EXTRA_ARGS+=(--mount "$(bind_mount "$git/config" "$WORKDIR/.git/config" ro)")
	fi
}

item_hash() {
	# Print a hash of what a git metadata entry says: the target of a
	# symlink, or the content of a file
	if [ -L "$1" ]; then
		printf 'link:%s' "$(readlink "$1")"
	elif [ -f "$1" ]; then
		hash_text <"$1"
	else
		printf 'none'
	fi
}

unsafe_git_keys() {
	# Print the keys of a git config file that are not on the list of keys
	# known not to run code, one per line. A URL that names a remote helper
	# (ext::, fd::, ...) is not safe either. Without git on the host, nothing
	# can run them.
	local entry key value
	command -v git >/dev/null 2>&1 || return 0
	git config --file "$1" --list -z 2>/dev/null | while IFS= read -r -d '' entry; do
		key="${entry%%$'\n'*}"
		value=""
		case "$entry" in *$'\n'*) value="${entry#*$'\n'}" ;; esac
		case "$(lower "$key")" in
		core.repositoryformatversion | core.filemode | core.bare | core.logallrefupdates | \
			core.ignorecase | core.precomposeunicode | core.symlinks | core.worktree | \
			core.autocrlf | core.eol | core.quotepath | core.sharedrepository | \
			extensions.objectformat | extensions.worktreeconfig | \
			remote.*.fetch | remote.*.push | remote.*.tagopt | remote.*.prune | \
			branch.*.remote | branch.*.pushremote | branch.*.merge | branch.*.rebase | \
			branch.*.description | submodule.*.active | user.name | user.email | \
			init.defaultbranch | gc.auto | pull.rebase | pull.ff | fetch.prune | \
			fetch.prunetags | push.default | push.autosetupremote) ;;
		remote.*.url | remote.*.pushurl | submodule.*.url)
			case "$value" in *::*) printf '%s\n' "$key" ;; esac
			;;
		*) printf '%s\n' "$key" ;;
		esac
	done || true
}

strip_unsafe_git_keys() {
	# Remove every unsafe key from the git config file $1, so the rest of
	# the file, the remotes and branches, stays
	local key
	unsafe_git_keys "$1" | while IFS= read -r key; do
		git config --file "$1" --unset-all "$key" || true
	done
}

risky_gitdir() {
	# Print every part of the git directory $1 that could make git on the host
	# run code, with the reason, one per line. Only a git directory below
	# $2/worktrees or $2/modules may have a commondir, and it must point at
	# $2. Hooks of the protected main repository are read-only and skipped,
	# and so is its config with --strict-git.
	local dir="$1" parent="$2" file key common

	# A commondir makes git read config and hooks from another folder
	if [ -e "$dir/commondir" ] || [ -L "$dir/commondir" ]; then
		common="$(cd "$dir" 2>/dev/null && cd -P "$(head -n 1 commondir)" 2>/dev/null && pwd -P || true)"
		if [ -z "$parent" ] || [ "$common" != "$parent" ]; then
			printf '%s\t%s\n' "$dir/commondir" "redirects git to other metadata"
		fi
	fi

	# Config keys that run commands
	for file in config config.worktree; do
		if [ "$STRICT_GIT" -eq 1 ] && [ "$dir" = "$PROTECTED_GIT" ] && [ "$file" = config ]; then
			continue
		fi
		if [ -L "$dir/$file" ]; then
			printf '%s\t%s\n' "$dir/$file" "is a symlink"
			continue
		fi
		[ -f "$dir/$file" ] || continue
		key="$(unsafe_git_keys "$dir/$file" | head -n 1)"
		[ -z "$key" ] || printf '%s\t%s\n' "$dir/$file" "sets $key"
	done

	# Hooks other than the samples git installs
	[ "$dir" != "$PROTECTED_GIT" ] || return 0
	if [ -L "$dir/hooks" ]; then
		printf '%s\t%s\n' "$dir/hooks" "is a symlink"
	elif [ -d "$dir/hooks" ]; then
		find "$dir/hooks" ! -type d ! -name '*.sample' 2>/dev/null | while IFS= read -r file; do
			printf '%s\t%s\n' "$file" "is a hook"
		done || true
	fi
}

scan_git_entry() {
	# Print the risky parts of one .git entry of the project: a folder with
	# its submodules and worktrees, a file that points elsewhere, or a link
	local entry="$1" head dir target
	if [ -L "$entry" ]; then
		printf '%s\t%s\n' "$entry" "is a symlink"
	elif [ -d "$entry" ]; then
		risky_gitdir "$entry" ""
		find "$entry/modules" "$entry/worktrees" -name HEAD -type f 2>/dev/null | while IFS= read -r head; do
			dir="$(dirname "$head")"
			[ -f "$dir/config" ] || [ -e "$dir/commondir" ] || continue
			risky_gitdir "$dir" "$entry"
		done || true
	elif [ -f "$entry" ]; then
		# A .git file names the real git directory; check it unless it is one
		# of the submodules or worktrees above
		target="$(sed -n 's/^gitdir: //p' "$entry" | head -n 1)"
		target="$(cd "$(dirname "$entry")" && cd -P "$target" 2>/dev/null && pwd -P || true)"
		case "$target" in
		"") printf '%s\t%s\n' "$entry" "points git to a missing folder" ;;
		*/.git/modules/* | */.git/worktrees/*) ;;
		*) risky_gitdir "$target" "" ;;
		esac
	fi
}

git_scan() {
	# Print every part of the project's git metadata that could make git on
	# the host run code: path, reason and a hash of its content, one per line
	local entry item reason
	find "$CWD" -name .git -prune -print 2>/dev/null | while IFS= read -r entry; do
		scan_git_entry "$entry"
	done | while IFS=$'\t' read -r item reason; do
		printf '%s\t%s\t%s\n' "$item" "$reason" "$(item_hash "$item")"
	done || true
}

review_git() {
	# Compare the project's git metadata with its state after the last
	# session and move new parts that could run code on the host into the
	# quarantine folder, unless you keep them. The first run in a project
	# trusts what is there, except a commondir of the main repository, which
	# git never writes.
	local when="$1" file current new item reason stamp
	[ "$UNSAFE_GIT" -eq 0 ] || return 0
	mkdir -p "$GIT_SIG_DIR"
	file="$GIT_SIG_DIR/$(printf '%s' "$CWD" | hash_text).tsv"
	current="$(git_scan)"
	if [ -f "$file" ]; then
		new="$(printf '%s\n' "$current" | grep -vxF -f "$file" | grep . || true)"
	else
		new="$(printf '%s\n' "$current" | grep -F "$CWD/.git/commondir"$'\t' || true)"
	fi

	# Show what changed and ask whether to keep it
	if [ -n "$new" ]; then
		if [ "$when" = start ]; then
			printf '%s git metadata of this project changed since the last pi-docker session\n' "$(paint 2 "31;1" "!")" >&2
		else
			printf '%s git metadata of this project changed during the session\n' "$(paint 2 "31;1" "!")" >&2
		fi
		printf '%s\n' "$new" | while IFS=$'\t' read -r item reason _; do
			printf '  %s %s\n' "$(paint 2 "31;1" "${item#"$CWD"/}")" "$reason" >&2
		done
		printf '  Git on your host would run what these name, for example when your\n  shell prompt or editor calls git status.\n' >&2
		if ask "  Keep them? Only if you made these changes yourself."; then
			printf '%s\n' "$current" >"$file"
			return 0
		fi

		# Move them out of the project, keeping their paths
		stamp="$QUARANTINE_DIR/$(date +%Y%m%d-%H%M%S)-$(random_id)"
		printf '%s\n' "$new" | while IFS=$'\t' read -r item reason _; do
			[ -e "$item" ] || [ -L "$item" ] || continue
			mkdir -p "$stamp$(dirname "$item")"
			if [ "$item" = "$CWD/.git/config" ] && [ -f "$item" ] && [ ! -L "$item" ]; then
				# Keep the project's config, take out only the unsafe keys
				cp "$item" "$stamp$item"
				strip_unsafe_git_keys "$item"
			else
				mv "$item" "$stamp$item"
			fi
		done
		printf '  %s moved to %s\n' "$(paint 2 32 "✓")" "${stamp/#"$HOME"/$TILDE}" >&2
		current="$(git_scan)"
	fi
	printf '%s\n' "$current" >"$file"
}
