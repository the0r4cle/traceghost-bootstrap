# traceghost-bootstrap

A two-node proof-of-concept for **first-contact bootstrap during a network
shutdown**: an Iran-side node announces its real IP to an outside broker using
one spoofed source address, and the broker replies with another spoofed source
address. Both sides print only the verified pair:

```
REAL_IP INBOUND_SPOOFED_IP
```

This is the first-connection test only — there is no tunnel, relay, or data
channel yet.

## Asymmetric spoofing model

The two legs use different spoofed sources, because the filters in each
direction differ:

```
Iran beacon (real R)                              Outside broker (NL)
   HELLO  src = A  (e.g. Arvan CDN IP)  ---------->  capture udp/44444
          dst = broker
          payload: real_ip=R, probe_spoof_ip=G
                                                          |
   PROBE  dst = R:44445                  <----------  src = G  (e.g. GitHub IP)
          payload: real_ip=R, src_spoof_ip=G, probe_spoof_ip=G
```

- **`A` = `hello_spoof_ip`** — the Iran-side egress spoof. Example: an Arvan
  CDN address that the path to the Netherlands broker permits. It is used
  only as the source of the HELLO and is never printed as the result.
- **`G` = `probe_spoof_ip`** — the inbound spoof the broker must use. Example:
  a GitHub address that Iran's shutdown filter allows to reach the Iran node.
  This is the spoofed IP in the printed pair.
- The authenticated HELLO carries `probe_spoof_ip=G`, so the broker can reply
  automatically without manual configuration. `--probe-spoof-ip` at the broker
  is an optional override (and can be repeated to try several candidates).
- The beacon rejects a PROBE whose source is not its configured
  `probe_spoof_ip`, even if the HMAC is valid.

## Nodes

| Binary | Where | Role |
|---|---|---|
| `tg-beacon` | Iran-side VPS | Sends HELLO from `hello_spoof_ip`; requests PROBE from `probe_spoof_ip`; verifies and prints `real_ip probe_spoof_ip`. |
| `tg-broker` | Outside VPS (e.g. Netherlands) | Captures HELLO, verifies HMAC, learns real IP, automatically sends PROBE from the requested/configured `probe_spoof_ip`. |

## Wire protocol

Every packet is a 72-byte UDP payload:

```
magic[8] = "TGBOOT02"
type           u8   (1 = HELLO, 2 = PROBE)
version        u8   (2)
reserved       u16  (0)
real_ip        u32  (network order — Iran node's real address)
src_spoof_ip   u32  (network order — source IP actually on this packet)
probe_spoof_ip u32  (network order — source IP for the PROBE leg)
timestamp      u64  (network order — unix seconds)
nonce          u64  (network order — random)
mac[32]             HMAC-SHA256 over the preceding 40 bytes
```

- HELLO: `src_spoof_ip = A`, `probe_spoof_ip = G`.
- PROBE: `src_spoof_ip = G`, `probe_spoof_ip = G`.
- The receiver checks that the wire source IP equals the authenticated
  `src_spoof_ip` field.
- Timestamps outside `max_skew` are rejected, and the broker rate-limits
  HELLOs per real IP.

## Preconditions (important)

This tool tests the first hop; it cannot create reachability that does not
exist:

1. **HELLO must be able to leave Iran and reach the broker.** Source
   `hello_spoof_ip` must be an address permitted by the Iranian egress filter
   (for example, an Arvan CDN IP), and the broker IP must be reachable from
   that path. If the shutdown blocks the broker purely by destination IP, no
   source spoof will make HELLO arrive; that is outside this tool's scope.
2. **PROBE must be allowed into Iran.** `probe_spoof_ip` must be an address
   the Iranian ingress filter permits (for example, a GitHub IP). Use a
   current, actually-whitelisted address — `140.82.112.3` is only an example
   GitHub address.
3. **Both hosting providers must allow source address spoofing** (or at least
   not drop your spoofed packets). This applies to both the Iran-side provider
   (spoofing Arvan for HELLO) and the outside provider (spoofing GitHub for
   PROBE).
4. Run only on infrastructure you own or are explicitly authorized to test.

## Build

Linux only (raw `AF_PACKET` capture and `IPPROTO_RAW` / `IP_HDRINCL` send).

```bash
make
make test
```

Requires root or `CAP_NET_RAW`. Optional:

```bash
sudo make setcap
```

## Key setup

Use the same key file on both hosts:

```bash
openssl rand -hex 32 > psk.hex
chmod 600 psk.hex
```

The loader accepts 64 hex characters (decoded to 32 bytes) or raw bytes of at
least 16 bytes.

## Run

On the outside broker (Netherlands VPS):

```bash
sudo ./tg-broker -c tg-broker.conf \
    --key-file psk.hex \
    --probe-spoof-ip 140.82.112.3
```

On the Iran-side node:

```bash
sudo ./tg-beacon -c tg-beacon.conf \
    --key-file psk.hex \
    --broker 198.51.100.10 \
    --real-ip 203.0.113.20 \
    --hello-spoof-ip <ARVAN_CDN_IP> \
    --probe-spoof-ip 140.82.112.3
```

Replace the example addresses with your broker and Iran VPS addresses and the
actual allowed Arvan CDN / GitHub IPs. If you omit `--probe-spoof-ip` at the
broker, it uses the `probe_spoof_ip` requested by the beacon's authenticated
HELLO. Repeat `--probe-spoof-ip` on the broker to try several candidate
inbound spoofs in one run.

Successful output on either side is exactly:

```
203.0.113.20 140.82.112.3
```

`tg-beacon` exits 0 after the first verified PROBE by default; add `--stay` to
keep listening. `tg-broker` keeps running; add `--once` to exit after the first
valid HELLO. Diagnostics go to stderr only with `--verbose`.

## Ports and filtering

Defaults are `hello_port = 44444`, `probe_port = 44445`, spoofed source port
`sport = 443`. If the shutdown also filters ports, set `hello_port` and
`probe_port` to a port that is permitted (for example `443` on both sides).
All traffic is UDP/IPv4. There is no TCP mode yet.

## Testing locally

The protocol and crypto tests need no privileges:

```bash
make test
```

A full end-to-end loopback test (adds 10.99.0.1/10.99.0.2 to `lo`, runs both
binaries, checks asymmetric spoofing, broker-requested spoof handling, wrong
source rejection, and wrong-key rejection) needs root:

```bash
sudo bash tests/loopback_test.sh
```

For a real two-host test, put the broker on the outside VPS and the beacon on
the Iran-side VPS; the broker does not bind an IP, it only captures frames.

## Current limitations

- Only UDP/IPv4, no fragmentation handling beyond avoiding it (payload is 72
  bytes).
- HMAC-SHA256 uses a pre-shared key on both nodes; it is authentication, not a
  public-key signature. An Ed25519 upgrade would let the broker hold only a
  public key.
- One-way notification only: the broker assumes a sent PROBE may arrive; the
  beacon's printed line is the actual proof of receipt. There is no ACK back
  to the broker yet.
- No replay cache beyond timestamp skew + per-real-IP rate limit.
- No encryption; only HMAC authentication. The payload is IP addresses and
  metadata, not secrets.
- `hello_spoof_ip` / `probe_spoof_ip` are configured IPv4 addresses, not CIDR
  ranges; pick one concrete whitelisted address per leg.
