# shellcheck shell=bash
#
# The images: build them from the repository and check that they exist.

build_image() {
	# Build the agent image and the proxy images from the repository
	local dir="$REPO_DIR"
	[ -f "$dir/Dockerfile" ] || die "Dockerfile not found in $dir"
	"$ENGINE" build --tag "$IMAGE" "$@" "$(host_path "$dir")"
	"$ENGINE" build --tag "$PROXY_IMAGE" "$@" "$(host_path "$dir/proxy/tinyproxy")"
	"$ENGINE" build --target gate --tag "$GATE_IMAGE" "$@" "$(host_path "$dir/proxy/gate")"
	if [ "$GUARD" = 1 ]; then
		"$ENGINE" build --target guard --tag "$GUARD_IMAGE" "$@" "$(host_path "$dir/proxy/gate")"
	fi
	exit 0
}

require_image() {
	# Stop with a hint when the image $1 has not been built
	"$ENGINE" image inspect "$1" >/dev/null 2>&1 ||
		die "image $1 not found; build it with: pi-docker --build"
}

check_images() {
	# Check that every image this session needs exists. The gate image also
	# runs the state review, so it is needed at every level.
	require_image "$IMAGE"
	if [ "$LEVEL" -eq 1 ]; then
		require_image "$PROXY_IMAGE"
	elif guard_enabled; then
		require_image "$GUARD_IMAGE"
	fi
	require_image "$GATE_IMAGE"
}
