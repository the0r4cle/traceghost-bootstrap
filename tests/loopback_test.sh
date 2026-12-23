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

HELLO_SPOOF=198.18.0.9          # egress spoof (stand-in for Arvan CDN IP)
PROBE_SPOOF=140.82.112.3        # inbound spoof (stand-in for GitHub IP)
REAL_IP=10.99.0.2

echo "[*] building"
make >/dev/null
echo "[*] unit tests"
make test

echo "[*] happy path (different spoofs per direction)"
timeout 10 ./tg-broker --iface lo --key-file "$TMP/psk.hex" \
    --hello-port 44444 --probe-port 44445 --probe-spoof-ip "$PROBE_SPOOF" \
    --probe-count 2 --probe-interval-ms 30 --min-interval-ms 200 --once \
    --verbose > "$TMP/broker.out" 2> "$TMP/broker.err" &
BPID=$!
sleep 0.3

timeout 6 ./tg-beacon --iface lo --key-file "$TMP/psk.hex" \
    --broker 10.99.0.1 --real-ip "$REAL_IP" \
    --hello-spoof-ip "$HELLO_SPOOF" --probe-spoof-ip "$PROBE_SPOOF" \
    --hello-port 44444 --probe-port 44445 --sport 443 \
    --interval 0.4 --timeout 4 --verbose > "$TMP/beacon.out" 2> "$TMP/beacon.err"

wait "$BPID"
BPID=""

echo "$REAL_IP $PROBE_SPOOF" > "$TMP/expected"
diff -u "$TMP/expected" "$TMP/beacon.out"
diff -u "$TMP/expected" "$TMP/broker.out"
test "$(wc -l < "$TMP/beacon.out")" -eq 1
test "$(wc -l < "$TMP/broker.out")" -eq 1
grep -q "hello_spoof=$HELLO_SPOOF" "$TMP/broker.err"
grep -q "requested_probe_spoof=$PROBE_SPOOF" "$TMP/broker.err"
grep -q "src $HELLO_SPOOF" "$TMP/beacon.err"
grep -q "request PROBE src $PROBE_SPOOF" "$TMP/beacon.err"
grep -q "src $PROBE_SPOOF" "$TMP/broker.err"
echo "[PASS] happy path used $HELLO_SPOOF for HELLO and $PROBE_SPOOF for PROBE, printed $REAL_IP $PROBE_SPOOF"

echo "[*] broker uses beacon-requested probe spoof when no override is set"
timeout 10 ./tg-broker --iface lo --key-file "$TMP/psk.hex" \
    --hello-port 44448 --probe-port 44449 \
    --probe-count 1 --probe-interval-ms 30 --min-interval-ms 200 --once \
    > "$TMP/req_broker.out" 2> "$TMP/req_broker.err" &
BPID=$!
sleep 0.3

timeout 6 ./tg-beacon --iface lo --key-file "$TMP/psk.hex" \
    --broker 10.99.0.1 --real-ip "$REAL_IP" \
    --hello-spoof-ip "$HELLO_SPOOF" --probe-spoof-ip "$PROBE_SPOOF" \
    --hello-port 44448 --probe-port 44449 --sport 443 \
    --interval 0.4 --timeout 4 > "$TMP/req_beacon.out" 2> "$TMP/req_beacon.err"

wait "$BPID"
BPID=""
diff -u "$TMP/expected" "$TMP/req_beacon.out"
diff -u "$TMP/expected" "$TMP/req_broker.out"
echo "[PASS] broker honored the requested probe_spoof_ip"

echo "[*] beacon rejects a PROBE sent from the wrong spoof IP"
timeout 4 ./tg-broker --iface lo --key-file "$TMP/psk.hex" \
    --hello-port 44450 --probe-port 44451 --probe-spoof-ip "$HELLO_SPOOF" \
    --probe-count 1 --min-interval-ms 200 \
    > "$TMP/wrongspoof_broker.out" 2> "$TMP/wrongspoof_broker.err" &
BPID2=$!
sleep 0.3

set +e
timeout 5 ./tg-beacon --iface lo --key-file "$TMP/psk.hex" \
    --broker 10.99.0.1 --real-ip "$REAL_IP" \
    --hello-spoof-ip "$HELLO_SPOOF" --probe-spoof-ip "$PROBE_SPOOF" \
    --hello-port 44450 --probe-port 44451 --sport 443 \
    --interval 0.4 --timeout 1.2 --verbose > "$TMP/wrongspoof_beacon.out" 2> "$TMP/wrongspoof_beacon.err"
BRC=$?
set -e

kill "$BPID2" 2>/dev/null || true
wait "$BPID2" 2>/dev/null || true
BPID2=""

test "$BRC" -eq 1
test ! -s "$TMP/wrongspoof_beacon.out"
test -s "$TMP/wrongspoof_broker.out"   # broker did send from its override
grep -q "probe_spoof_ip is not the expected source" "$TMP/wrongspoof_beacon.err"
echo "[PASS] beacon ignored PROBE from wrong spoof and timed out"

echo "[*] wrong-key rejection"
timeout 4 ./tg-broker --iface lo --key-file "$TMP/psk.hex" \
    --hello-port 44446 --probe-port 44447 --probe-spoof-ip "$PROBE_SPOOF" \
    --probe-count 1 --min-interval-ms 200 \
    > "$TMP/bad_broker.out" 2> "$TMP/bad_broker.err" &
BPID2=$!
sleep 0.3

set +e
timeout 5 ./tg-beacon --iface lo --key-file "$TMP/wrong.hex" \
    --broker 10.99.0.1 --real-ip "$REAL_IP" \
    --hello-spoof-ip "$HELLO_SPOOF" --probe-spoof-ip "$PROBE_SPOOF" \
    --hello-port 44446 --probe-port 44447 --sport 443 \
    --interval 0.4 --timeout 1.2 > "$TMP/bad_beacon.out" 2> "$TMP/bad_beacon.err"
BRC=$?
set -e

kill "$BPID2" 2>/dev/null || true
wait "$BPID2" 2>/dev/null || true
BPID2=""

test "$BRC" -eq 1
test ! -s "$TMP/bad_beacon.out"
test ! -s "$TMP/bad_broker.out"
echo "[PASS] wrong key produced no output and beacon exited 1"

echo "all loopback tests passed"
