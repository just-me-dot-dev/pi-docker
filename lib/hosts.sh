# shellcheck shell=bash
#
# Hosts pi may send data to: the model providers, the allow file and
# --allow.

valid_host() {
	# Succeed when $1 is a plain host name or IPv4 address
	case "$1" in
	"" | .* | *. | *..* | *[!A-Za-z0-9.-]*) return 1 ;;
	*) return 0 ;;
	esac
}

provider_hosts() {
	# Print the hosts of every provider in $PROVIDERS, one per line. Hosts
	# keep their "auth:" mark, so callers can tell login hosts apart.
	local file name line found
	file="$REPO_DIR/proxy/providers.txt"
	[ -f "$file" ] || die "provider list not found: $file"
	for name in $PROVIDERS; do
		found=0
		while read -r line; do
			case "$line" in "" | \#*) continue ;; esac
			# shellcheck disable=SC2086 # Split the line into its fields
			set -- $line
			[ "$1" = "$name" ] || continue
			shift
			printf '%s\n' "$@"
			found=1
		done <"$file"
		[ "$found" -eq 1 ] || die "unknown provider: $name (see proxy/providers.txt)"
	done
}

file_hosts() {
	# Print the hosts of the allow file, one per line. Lines that are not a
	# host name are skipped with a note, so they never become a pattern.
	local host
	[ -f "$ALLOW_FILE" ] || return 0
	sed 's/#.*//' "$ALLOW_FILE" | awk 'NF { print tolower($1) }' | while IFS= read -r host; do
		if valid_host "$host"; then
			printf '%s\n' "$host"
		else
			printf 'pi-docker: allow file: not a host name, skipped: %s\n' "$host" >&2
		fi
	done
}

allowed_hosts() {
	# Print every host the level 1 proxy lets through, without marks, one per
	# line
	local host
	{
		provider_hosts
		for host in $ALLOW; do printf '%s\n' "$host"; done
		file_hosts
	} | sed 's/^auth://' | sort -u
}

ensure_allow_file() {
	# Create the allow file with a short explanation, so the proxy can mount
	# its folder and you find the file
	mkdir -p "$CONFIG_DIR"
	[ -f "$ALLOW_FILE" ] || cat >"$ALLOW_FILE" <<'HEADER'
# Hosts pi may send data to (POST, PUT, ...), one per line. Reading the web
# needs no entry. At levels 2 and 3, changes apply at once, no restart.
# Example:
# api.example.com
HEADER
}

save_hosts() {
	# Add the hosts given with --allow to the allow file, once each
	local host
	ensure_allow_file
	for host in $ALLOW_FLAGS; do
		host="$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')"
		if file_hosts | grep -qxF "$host"; then
			printf '%s %s is already in the allow file\n' "$(paint 2 2 "i")" "$(paint 2 "32;1" "$host")" >&2
		else
			printf '%s\n' "$host" >>"$ALLOW_FILE"
			printf '%s saved %s to %s\n' "$(paint 2 32 "✓")" "$(paint 2 "32;1" "$host")" "$ALLOW_FILE_SHORT" >&2
		fi
	done
}

list_hosts() {
	# Show every host pi may reach for sending data, and where it comes from
	local host
	provider_hosts | sed 's/^auth://' | list_group "model provider" "($PROVIDERS)" 36
	printf '\n'
	file_hosts | list_group "allow file" "$ALLOW_FILE_SHORT" 32
	printf '\n'
	for host in $ALLOW; do printf '%s\n' "$host"; done |
		list_group "this session" "(--allow, PI_DOCKER_ALLOW)" 33
	list_forges
	printf '\n%s\n' "$(paint 1 2 "Everything else can only be read.")"
}
