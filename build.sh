#!/usr/bin/env bash
# Builds static binaries inside an Incus VM.
# Outputs to dist/evil-set and dist/evil-filter.
#
# Requires: ./setup.sh has been run to create the 'evil-bit-dev' image.
set -euo pipefail

BUILDER="evil-bit-build"
IMAGE="local:evil-bit-dev"
PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Skip rebuild if dist/ is newer than all source files
if [[ -x "$PROJECT_DIR/dist/evil-set" && -x "$PROJECT_DIR/dist/evil-filter" ]]; then
	newest_src=$(find "$PROJECT_DIR" -name '*.c' -o -name '*.h' -o -name 'Makefile' | \
		grep -v dist | xargs stat -c %Y | sort -rn | head -1)
	oldest_bin=$(stat -c %Y "$PROJECT_DIR/dist/evil-set" "$PROJECT_DIR/dist/evil-filter" | sort -n | head -1)
	if [[ "$oldest_bin" -gt "$newest_src" ]]; then
		echo "dist/ is up to date, skipping build. Use 'make clean dist' to force."
		exit 0
	fi
fi

if ! incus image list --format csv | grep -q "evil-bit-dev"; then
	echo "Image 'evil-bit-dev' not found. Run 'make setup' first."
	exit 1
fi

echo "=== Launching build VM ==="
incus launch "$IMAGE" "$BUILDER" --vm
trap "incus delete --force $BUILDER 2>/dev/null" EXIT

until incus exec "$BUILDER" -- true 2>/dev/null; do sleep 1; done

echo "=== Pushing source ==="
tar czf /tmp/evil-bit-src.tar.gz \
	--exclude='.git' --exclude='*.o' --exclude='vmlinux.h' \
	--exclude='*.skel.h' --exclude='evil-set/evil-set' \
	--exclude='evil-filter/evil-filter' --exclude='dist' \
	-C "$(dirname "$PROJECT_DIR")" "$(basename "$PROJECT_DIR")"
incus file push /tmp/evil-bit-src.tar.gz "$BUILDER/tmp/"
incus exec "$BUILDER" -- tar xzf /tmp/evil-bit-src.tar.gz -C /root/
rm -f /tmp/evil-bit-src.tar.gz

echo "=== Building (static) ==="
incus exec "$BUILDER" -- bash -c \
	'make -C /root/evil-bit -j$(nproc) LDFLAGS="-static" LDLIBS="$(pkg-config --libs --static libbpf)"'

echo "=== Pulling binaries ==="
mkdir -p "$PROJECT_DIR/dist"
incus file pull "$BUILDER/root/evil-bit/evil-set/evil-set" "$PROJECT_DIR/dist/"
incus file pull "$BUILDER/root/evil-bit/evil-filter/evil-filter" "$PROJECT_DIR/dist/"

file "$PROJECT_DIR/dist/evil-set"
echo "Output: dist/evil-set, dist/evil-filter"
