#!/usr/bin/env bash
# End-to-end test using two Incus VMs on the same bridge network.
# Uses static binaries from dist/ (built by ./build.sh).
#
# Usage: ./test/e2e.sh [--keep]
#   --keep  Don't delete VMs on exit (useful for debugging)
set -euo pipefail

ATTACKER="evil-attacker"
DEFENDER="evil-defender"
IMAGE="images:ubuntu/24.04"
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
KEEP=false

for arg in "$@"; do
	[[ "$arg" == "--keep" ]] && KEEP=true
done

# Check binaries exist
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

# --- Launch vanilla VMs (static binaries, no deps needed) ---

echo "=== Launching VMs ==="
incus launch "$IMAGE" "$ATTACKER" --vm
incus launch "$IMAGE" "$DEFENDER" --vm
wait_for_vm "$ATTACKER"
wait_for_vm "$DEFENDER"

# --- Push binaries ---

echo ""
echo "=== Pushing binaries ==="
for vm in "$ATTACKER" "$DEFENDER"; do
	incus exec "$vm" -- mkdir -p /opt/evil-bit
	incus file push "$PROJECT_DIR/dist/evil-set" "$vm/opt/evil-bit/"
	incus file push "$PROJECT_DIR/dist/evil-filter" "$vm/opt/evil-bit/"
	incus exec "$vm" -- chmod +x /opt/evil-bit/evil-set /opt/evil-bit/evil-filter
	echo "  $vm: done"
done

DEFENDER_IP=$(incus exec "$DEFENDER" -- hostname -I | awk '{print $1}')
echo "  Defender IP: $DEFENDER_IP"

# -------------------------------------------------------------------

echo ""
echo "=== Test 1: Baseline ping (no BPF tools) ==="
if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  PASS — ping works without tools"
else
	echo "  FAIL — baseline ping failed (network issue?)"
	exit 1
fi

echo ""
echo "=== Test 2: evil-set on attacker + evil-filter on defender ==="
incus exec -T "$DEFENDER" -- bash -c \
	'/opt/evil-bit/evil-filter > /tmp/filter.log 2>&1 &'
incus exec -T "$ATTACKER" -- bash -c \
	'/opt/evil-bit/evil-set > /tmp/set.log 2>&1 &'
sleep 2

# Verify programs are running
for vm in "$ATTACKER" "$DEFENDER"; do
	if ! incus exec "$vm" -- pgrep -f "evil-(set|filter)" > /dev/null 2>&1; then
		echo "  WARNING: BPF program not running on $vm. Log:"
		incus exec "$vm" -- cat /tmp/set.log /tmp/filter.log 2>/dev/null | sed 's/^/    /'
	fi
done

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  FAIL — ping succeeded (should have been blocked)"
	echo "  evil-set log:"
	incus exec "$ATTACKER" -- cat /tmp/set.log 2>/dev/null | sed 's/^/    /'
	echo "  evil-filter log:"
	incus exec "$DEFENDER" -- cat /tmp/filter.log 2>/dev/null | sed 's/^/    /'
	exit 1
else
	echo "  PASS — ping blocked (evil bit set + dropped)"
fi

echo ""
echo "=== Test 3: Stop evil-set, keep evil-filter ==="
incus exec "$ATTACKER" -- pkill -INT evil-set 2>/dev/null || true
sleep 1

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  PASS — ping works (evil bit no longer set, filter passes clean traffic)"
else
	echo "  FAIL — ping still blocked"
	exit 1
fi

# Stop evil-filter and grab logs
incus exec "$DEFENDER" -- pkill -INT evil-filter 2>/dev/null || true
sleep 1

echo ""
echo "=== Stats ==="
echo "  Attacker (evil-set):"
incus exec "$ATTACKER" -- tail -4 /tmp/set.log 2>/dev/null | sed 's/^/    /'
echo "  Defender (evil-filter):"
incus exec "$DEFENDER" -- tail -4 /tmp/filter.log 2>/dev/null | sed 's/^/    /'

echo ""
echo "=== All tests passed ==="
