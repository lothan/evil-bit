#!/usr/bin/env bash
# Test evil-only mode (-e) of evil-filter.
# With -e, evil-filter drops non-evil packets and passes evil ones.
#
# Usage: ./test/evil-only.sh [--keep]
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
echo "=== Test 1: evil-filter -e without evil-set — ping blocked ==="
incus exec "$DEFENDER" -- /opt/evil-bit/evil-filter -d -e

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  FAIL — ping should have been blocked (no evil bit = dropped)"
	exit 1
else
	echo "  PASS — ping blocked (non-evil packets dropped)"
fi

echo ""
echo "=== Test 2: evil-filter -e without evil-set — TCP blocked ==="
incus exec -T "$DEFENDER" -- bash -c 'nc -l -p 8080 > /tmp/recv-8080 2>&1 &'
sleep 1

incus exec "$ATTACKER" -- bash -c "echo 'should-not-arrive' | nc -w 2 $DEFENDER_IP 8080" || true
sleep 1

r8080=$(incus exec "$DEFENDER" -- cat /tmp/recv-8080 2>/dev/null || true)
if [[ -z "$r8080" ]]; then
	echo "  PASS — TCP data blocked (non-evil packets dropped)"
else
	echo "  FAIL — TCP data should have been blocked. Got: '$r8080'"
	exit 1
fi

echo ""
echo "=== Test 3: Add evil-set — ping works ==="
incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -d

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  PASS — ping works (evil bit set = allowed through)"
else
	echo "  FAIL — ping should have worked (evil packets should pass)"
	exit 1
fi

echo ""
echo "=== Test 4: evil-set active — TCP data passes ==="
incus exec -T "$DEFENDER" -- bash -c 'nc -l -p 9090 > /tmp/recv-9090 2>&1 &'
sleep 1

incus exec "$ATTACKER" -- bash -c "echo 'evil-data' | nc -w 2 $DEFENDER_IP 9090"
sleep 1

r9090=$(incus exec "$DEFENDER" -- cat /tmp/recv-9090 2>/dev/null || true)
if [[ "$r9090" == *"evil-data"* ]]; then
	echo "  PASS — TCP data received (evil packets allowed)"
else
	echo "  FAIL — TCP data should have been received. Got: '$r9090'"
	exit 1
fi

echo ""
echo "=== Test 5: evil-set active — UDP data passes ==="
incus exec -T "$DEFENDER" -- bash -c 'nc -u -l -p 7070 > /tmp/recv-udp 2>&1 &'
sleep 1

incus exec "$ATTACKER" -- bash -c "echo 'evil-udp' | nc -u -w 2 $DEFENDER_IP 7070"
sleep 1

rudp=$(incus exec "$DEFENDER" -- cat /tmp/recv-udp 2>/dev/null || true)
if [[ "$rudp" == *"evil-udp"* ]]; then
	echo "  PASS — UDP data received (evil packets allowed)"
else
	echo "  FAIL — UDP data should have been received. Got: '$rudp'"
	exit 1
fi

echo ""
echo "=== Test 6: Remove evil-set — ping blocked again ==="
incus exec "$ATTACKER" -- /opt/evil-bit/evil-set -u

if incus exec "$ATTACKER" -- ping -c 3 -W 2 "$DEFENDER_IP" > /dev/null 2>&1; then
	echo "  FAIL — ping should have been blocked"
	exit 1
else
	echo "  PASS — ping blocked (evil-set removed, packets are non-evil)"
fi

echo ""
echo "=== Test 7: Remove evil-set — TCP blocked again ==="
incus exec -T "$DEFENDER" -- bash -c 'nc -l -p 8081 > /tmp/recv-8081 2>&1 &'
sleep 1

incus exec "$ATTACKER" -- bash -c "echo 'clean-data' | nc -w 2 $DEFENDER_IP 8081" || true
sleep 1

r8081=$(incus exec "$DEFENDER" -- cat /tmp/recv-8081 2>/dev/null || true)
if [[ -z "$r8081" ]]; then
	echo "  PASS — TCP data blocked (non-evil packets dropped)"
else
	echo "  FAIL — TCP data should have been blocked. Got: '$r8081'"
	exit 1
fi

incus exec "$DEFENDER" -- /opt/evil-bit/evil-filter -u

echo ""
echo "=== All tests passed ==="
