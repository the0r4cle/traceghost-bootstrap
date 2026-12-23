#!/usr/bin/env bash
# Loopback integration test. Run as root on Linux (needs CAP_NET_RAW and ip).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root (needs raw sockets + loopback address setup)" >&2
    exit 1
fi

TMP=$(mktemp -d)
ADD1=0
ADD2=0
BPID=""
BPID2=""

cleanup() {
    [ -n "$BPID" ] && kill "$BPID" 2>/dev/null || true
    [ -n "$BPID2" ] && kill "$BPID2" 2>/dev/null || true
    [ -n "$BPID" ] && wait "$BPID" 2>/dev/null || true
    [ -n "$BPID2" ] && wait "$BPID2" 2>/dev/null || true
    [ "$ADD1" -eq 1 ] && ip addr del 10.99.0.1/32 dev lo 2>/dev/null || true
    [ "$ADD2" -eq 1 ] && ip addr del 10.99.0.2/32 dev lo 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

if ! ip addr show dev lo | grep -q '10\.99\.0\.1/32'; then
    ip addr add 10.99.0.1/32 dev lo
    ADD1=1
fi
if ! ip addr show dev lo | grep -q '10\.99\.0\.2/32'; then
    ip addr add 10.99.0.2/32 dev lo
    ADD2=1
fi

printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' > "$TMP/psk.hex"
printf 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' > "$TMP/wrong.hex"

HELLO1=198.18.0.9              # egress candidates (stand-in for Arvan CDN)
HELLO2=198.18.0.10
PROBE1=140.82.112.1            # 140.82.112.0/30 -> .1, .2 (GitHub stand-in)
PROBE2=140.82.112.2
REAL_IP=10.99.0.2

echo "[*] building"
make >/dev/null
echo "[*] unit tests"
make test

echo "[*] happy path: multiple HELLO sources and multiple PROBE CIDR candidates"
timeout 12 ./tg-broker --iface lo --key-file "$TMP/psk.hex" \
    --range 140.82.112.0/30 \
    --hello-port 44444 --probe-port 44445 --rate 0 --probe-count 1 \
    --min-interval-ms 100 --timeout 2 --verbose \
    > "$TMP/broker.out" 2> "$TMP/broker.err" &
BPID=$!
sleep 0.3

timeout 6 ./tg-beacon --iface lo --key-file "$TMP/psk.hex" \
    --broker 10.99.0.1 --real-ip "$REAL_IP" \
    --range "$HELLO1" --range "$HELLO2" \
    --hello-port 44444 --probe-port 44445 --sport 443 \
    --rate 0 --interval 0.5 --timeout 1.5 --verbose \
    > "$TMP/beacon.out" 2> "$TMP/beacon.err"

wait "$BPID"
BPID=""

printf '%s %s\n' "$REAL_IP" "$PROBE1" "$REAL_IP" "$PROBE2" | sort > "$TMP/expected_beacon"
printf '%s %s\n' "$REAL_IP" "$HELLO1" "$REAL_IP" "$HELLO2" | sort > "$TMP/expected_broker"
sort "$TMP/beacon.out" > "$TMP/beacon.sorted"
sort "$TMP/broker.out" > "$TMP/broker.sorted"

diff -u "$TMP/expected_beacon" "$TMP/beacon.sorted"
diff -u "$TMP/expected_broker" "$TMP/broker.sorted"
test "$(wc -l < "$TMP/beacon.out")" -eq 2
test "$(wc -l < "$TMP/broker.out")" -eq 2
grep -q "sweeping 2 PROBE source candidates" "$TMP/broker.err"
grep -q "PROBE source candidates: 2" "$TMP/broker.err"
for proto in udp tcp icmp; do
    grep -q "verified HELLO via $proto" "$TMP/broker.err"
    grep -q "verified PROBE via $proto" "$TMP/beacon.err"
done
echo "[PASS] beacon accepted PROBE from both CIDR sources; broker accepted both HELLO sources"
echo "[PASS] beacon printed $PROBE1 and $PROBE2; broker printed $HELLO1 and $HELLO2"
echo "[PASS] all three protocols (udp, tcp, icmp) verified in both directions"

echo "[*] single-protocol selection: tcp only"
timeout 8 ./tg-broker --iface lo --key-file "$TMP/psk.hex" \
    --range 140.82.112.0/30 --proto tcp \
    --hello-port 44452 --probe-port 44453 --rate 0 --probe-count 1 \
    --min-interval-ms 100 --timeout 1.5 --verbose \
    > "$TMP/tcp_broker.out" 2> "$TMP/tcp_broker.err" &
BPID=$!
sleep 0.3

timeout 6 ./tg-beacon --iface lo --key-file "$TMP/psk.hex" \
    --broker 10.99.0.1 --real-ip "$REAL_IP" --range "$HELLO1" --proto tcp \
    --hello-port 44452 --probe-port 44453 --sport 443 \
    --rate 0 --interval 0.5 --timeout 1.0 --verbose \
    > "$TMP/tcp_beacon.out" 2> "$TMP/tcp_beacon.err"

wait "$BPID"
BPID=""

printf '%s %s\n' "$REAL_IP" "$PROBE1" "$REAL_IP" "$PROBE2" | sort > "$TMP/tcp_expected_beacon"
printf '%s %s\n' "$REAL_IP" "$HELLO1" > "$TMP/tcp_expected_broker"
sort "$TMP/tcp_beacon.out" > "$TMP/tcp_beacon.sorted"
diff -u "$TMP/tcp_expected_beacon" "$TMP/tcp_beacon.sorted"
diff -u "$TMP/tcp_expected_broker" "$TMP/tcp_broker.out"
grep -q "verified HELLO via tcp" "$TMP/tcp_broker.err"
grep -q "verified PROBE via tcp" "$TMP/tcp_beacon.err"
! grep -q "verified HELLO via udp" "$TMP/tcp_broker.err"
! grep -q "verified HELLO via icmp" "$TMP/tcp_broker.err"
! grep -q "verified PROBE via udp" "$TMP/tcp_beacon.err"
! grep -q "verified PROBE via icmp" "$TMP/tcp_beacon.err"
echo "[PASS] --proto tcp sent and accepted only TCP SYN packets"

echo "[*] wrong-key rejection"
timeout 4 ./tg-broker --iface lo --key-file "$TMP/psk.hex" \
    --range 140.82.112.0/30 \
    --hello-port 44446 --probe-port 44447 --rate 0 --probe-count 1 \
    --min-interval-ms 100 --timeout 1.5 --verbose \
    > "$TMP/bad_broker.out" 2> "$TMP/bad_broker.err" &
BPID2=$!
sleep 0.3

set +e
timeout 5 ./tg-beacon --iface lo --key-file "$TMP/wrong.hex" \
    --broker 10.99.0.1 --real-ip "$REAL_IP" --range "$HELLO1" \
    --hello-port 44446 --probe-port 44447 --sport 443 \
    --rate 0 --interval 0.5 --timeout 1.0 --verbose \
    > "$TMP/bad_beacon.out" 2> "$TMP/bad_beacon.err"
BRC=$?
set -e

wait "$BPID2" 2>/dev/null || true
BPID2=""

test "$BRC" -eq 1
test ! -s "$TMP/bad_beacon.out"
test ! -s "$TMP/bad_broker.out"
grep -q "bad HMAC" "$TMP/bad_broker.err"
echo "[PASS] wrong key produced no output and beacon exited 1"

echo "all loopback tests passed"
