#!/usr/bin/env bash
# Creates a custom Incus VM image with build dependencies pre-installed.
# Run once, then use 'make test' for fast test cycles.
#
# Usage: ./setup.sh
set -euo pipefail

BUILDER="evil-bit-builder"
IMAGE="images:ubuntu/24.04"
ALIAS="evil-bit-dev"

if incus image list --format csv | grep -q "$ALIAS"; then
	echo "Image '$ALIAS' already exists. Delete it first with:"
	echo "  incus image delete $ALIAS"
	exit 1
fi

echo "=== Launching builder VM ==="
incus launch "$IMAGE" "$BUILDER" --vm
trap "incus delete --force $BUILDER 2>/dev/null" EXIT

echo "  Waiting for boot..."
until incus exec "$BUILDER" -- true 2>/dev/null; do sleep 1; done
incus exec "$BUILDER" -- cloud-init status --wait 2>/dev/null || true

echo ""
echo "=== Installing build dependencies ==="
incus exec "$BUILDER" -- bash -c "
	apt-get update -qq > /dev/null &&
	apt-get install -y -qq \
		clang llvm gcc make pkg-config \
		libbpf-dev libelf-dev zlib1g-dev \
		libzstd-dev liblzma-dev libbz2-dev \
		linux-tools-common linux-tools-\$(uname -r)
"

echo ""
echo "=== Publishing image ==="
incus stop "$BUILDER"
trap - EXIT
incus publish "$BUILDER" --alias "$ALIAS" --reuse
incus delete "$BUILDER"

echo ""
echo "Image '$ALIAS' is ready."
