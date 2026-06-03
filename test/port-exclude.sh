#!/usr/bin/env bash
# Test port exclusion (-x) feature of evil-set.
# Uses static binaries from dist/.
#
# Usage: ./test/port-exclude.sh [--keep]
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
echo "=== Test 1: Baseline — TCP on 8080 and 9090 both work ==="
incus exec -T "$DEFENDER" -- bash -c 'nc -l -p 8080 > /tmp/recv-8080 2>&1 &'
incus exec -T "$DEFENDER" -- bash -c 'nc -l -p 9090 > /tmp/recv-9090 2>&1 &'
sleep 1

incus exec "$ATTACKER" -- bash -c "echo 'hello-8080' | nc -w 2 $DEFENDER_IP 8080"
incus exec "$ATTACKER" -- bash -c "echo 'hello-9090' | nc -w 2 $DEFENDER_IP 9090"
sleep 1

r8080=$(incus exec "$DEFENDER" -- cat /tmp/recv-8080 2>/dev/null || true)
r9090=$(incus exec "$DEFENDER" -- cat /tmp/recv-9090 2>/dev/null || true)

if [[ "$r8080" == *"hello-8080"* ]] && [[ "$r9090" == *"hello-9090"* ]]; then
	echo "  PASS — both ports work without tools"
else
	echo "  FAIL — baseline TCP failed (8080: '$r8080', 9090: '$r9090')"
	exit 1
fi

echo ""
echo "=== Test 2: evil-set -x 8080 + evil-filter — port 8080 passes, 9090 blocked ==="
incus exec "$DEFENDER" -- /opt/evil-bit/evil-filter -d
incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -d -x 8080

# Test excluded port (8080) — should work
incus exec -T "$DEFENDER" -- bash -c 'nc -l -p 8080 > /tmp/recv-8080 2>&1 &'
sleep 1
incus exec "$ATTACKER" -- bash -c "echo 'pass-8080' | nc -w 2 $DEFENDER_IP 8080" || true
sleep 1

r8080=$(incus exec "$DEFENDER" -- cat /tmp/recv-8080 2>/dev/null || true)
if [[ "$r8080" == *"pass-8080"* ]]; then
	echo "  PASS — port 8080 (excluded) gets through"
else
	echo "  FAIL — port 8080 was blocked (expected pass). Got: '$r8080'"
	exit 1
fi

# Test non-excluded port (9090) — should be blocked
incus exec -T "$DEFENDER" -- bash -c 'nc -l -p 9090 > /tmp/recv-9090 2>&1 &'
sleep 1
incus exec "$ATTACKER" -- bash -c "echo 'block-9090' | nc -w 2 $DEFENDER_IP 9090" || true
sleep 1

r9090=$(incus exec "$DEFENDER" -- cat /tmp/recv-9090 2>/dev/null || true)
if [[ -z "$r9090" ]]; then
	echo "  PASS — port 9090 (not excluded) was blocked"
else
	echo "  FAIL — port 9090 should have been blocked. Got: '$r9090'"
	exit 1
fi

echo ""
echo "=== Test 3: ICMP always marked (not excludable) ==="
if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  FAIL — ping should have been blocked"
	exit 1
else
	echo "  PASS — ping blocked (ICMP always gets evil bit)"
fi

incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -u
incus exec "$DEFENDER" -- /opt/evil-bit/evil-filter -u

echo ""
echo "=== All tests passed ==="
