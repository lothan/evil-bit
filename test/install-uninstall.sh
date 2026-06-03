#!/usr/bin/env bash
# Test install (-d) and uninstall (-u) modes.
# Uses static binaries from dist/.
#
# Usage: ./test/install-uninstall.sh [--keep]
set -euo pipefail

ATTACKER="evil-attacker"
DEFENDER="evil-defender"
IMAGE="images:ubuntu/24.04"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
KEEP=false

for arg in "$@"; do
	[[ "$arg" == "--keep" ]] && KEEP=true
done

if [[ ! -x "$PROJECT_DIR/dist/evil-set" ]] || [[ ! -x "$PROJECT_DIR/dist/evil-filter" ]]; then
	echo "dist/ binaries not found. Run 'make dist' first."
	exit 1
fi

cleanup() {
	echo ""
	echo "=== Cleanup ==="
	incus delete --force "$ATTACKER" 2>/dev/null && echo "  Deleted $ATTACKER" || true
	incus delete --force "$DEFENDER" 2>/dev/null && echo "  Deleted $DEFENDER" || true
}

if ! $KEEP; then
	trap cleanup EXIT
fi

wait_for_vm() {
	local vm="$1"
	echo "  Waiting for $vm..."
	until incus exec "$vm" -- true 2>/dev/null; do sleep 1; done
}

echo "=== Launching VMs ==="
incus launch "$IMAGE" "$ATTACKER" --vm
incus launch "$IMAGE" "$DEFENDER" --vm
wait_for_vm "$ATTACKER"
wait_for_vm "$DEFENDER"

echo ""
echo "=== Pushing binaries ==="
for vm in "$ATTACKER" "$DEFENDER"; do
	incus exec "$vm" -- mkdir -p /opt/evil-bit
	incus file push "$PROJECT_DIR/dist/evil-set" "$vm/opt/evil-bit/"
	incus file push "$PROJECT_DIR/dist/evil-filter" "$vm/opt/evil-bit/"
	incus exec "$vm" -- chmod +x /opt/evil-bit/evil-set /opt/evil-bit/evil-filter
done

DEFENDER_IP=$(incus exec "$DEFENDER" -- hostname -I | awk '{print $1}')
echo "  Defender IP: $DEFENDER_IP"

# -------------------------------------------------------------------

echo ""
echo "=== Test 1: Install both, verify ping blocked ==="
incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -d
incus exec "$DEFENDER" -- /opt/evil-bit/evil-filter -d

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  FAIL — ping should have been blocked"
	exit 1
else
	echo "  PASS — ping blocked (both installed)"
fi

echo ""
echo "=== Test 2: Uninstall evil-set, verify ping works ==="
incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -u

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  PASS — ping works (evil-set uninstalled, no evil bit set)"
else
	echo "  FAIL — ping still blocked after uninstall"
	exit 1
fi

echo ""
echo "=== Test 3: Reinstall evil-set, verify blocked again ==="
incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -d

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  FAIL — ping should have been blocked"
	exit 1
else
	echo "  PASS — ping blocked (reinstalled)"
fi

echo ""
echo "=== Test 4: Uninstall evil-filter, verify ping works ==="
incus exec "$DEFENDER" -- /opt/evil-bit/evil-filter -u

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  PASS — ping works (evil-filter uninstalled, evil bit ignored)"
else
	echo "  FAIL — ping still blocked after filter uninstall"
	exit 1
fi

echo ""
echo "=== Test 5: Clean uninstall of evil-set ==="
incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -u
echo "  PASS — uninstalled cleanly"

echo ""
echo "=== All tests passed ==="
