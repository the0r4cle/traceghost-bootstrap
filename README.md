# traceghost-bootstrap

A two-node proof-of-concept for **first-contact bootstrap during a network
shutdown**, using range scanning and content-based authentication. There are
no config files: everything is passed on the command line.

Each node tries a range of spoofed source addresses and accepts the other
side's packets based only on the authenticated packet content. Each node prints
`REAL_IP SPOOFED_IP` for the source spoofs it actually observes.

**Protocols:** UDP, TCP SYN, and ICMP Echo are all supported and can run
simultaneously (default `--proto all`). Both sides accept the same
repeatable `--proto` selector, so you can test `udp`, `tcp`, `icmp`, any
combination, or all three at once.

## Flow

```
Iran beacon (real R)                              Outside broker (NL)
  HELLO  src = A1..An (candidate egress spoofs) ---->  accept by HMAC/content
         dst = broker                                  print:  R A_i
         payload: real_ip=R, src_spoof=A_i
         encapsulated over udp, tcp-syn, and/or icmp
                                                              |
  PROBE  dst = R:44445                  <-------------  src = G1..Gm (candidate ingress spoofs)
         payload: real_ip=R, src_spoof=G_j            print:  R G_j
         print: R G_j
```

- **Beacon `--range`** = candidate source IPs (IPs or CIDRs) to spoof on
  outgoing HELLOs. Example: Arvan CDN ranges that may be allowed to reach the
  Netherlands broker.
- **Broker `--range`** = candidate source IPs (IPs or CIDRs) to spoof on
  outgoing PROBEs. Example: GitHub ranges that may be allowed into Iran.
- The broker accepts any HELLO whose HMAC, type, timestamp, and wire-source
  binding verify — there is no preconfigured expected source. It prints
  `R A_i`, which tells you which egress spoof actually reached the broker.
- The beacon accepts any PROBE whose HMAC, type, real IP, and timestamp verify
  — there is no `--probe-spoof-ip` and no expected-source pinning. It prints
  `R G_j`, which tells you which ingress spoof actually reached Iran.
- Both sides keep scanning ranges and printing newly observed pairs.

## Protocol modes

For each candidate source IP, the sender emits one authenticated message per
selected protocol. The receiver accepts the message if its protocol is enabled
and its content validates. Both sides should use overlapping `--proto` values.

| Mode | `--proto` | Wire encapsulation |
|---|---|---|
| UDP | `udp` | IPv4 proto 17, `sport=443` (default) -> `hello_port` / `probe_port` |
| TCP SYN | `tcp` | IPv4 proto 6, SYN flag, 20-byte TCP header + 68-byte auth payload after it |
| ICMP | `icmp` | IPv4 proto 1, ICMP Echo Request (type 8) with `--icmp-id` (default `0x5447`) and 68-byte payload |

TCP mode is a single SYN packet carrying the authenticated payload; there is
no TCP handshake. ICMP mode uses Echo Requests, so the target kernel may emit
normal Echo Replies to the spoofed source — that traffic is outside this tool.

## Nodes

| Binary | Where | Role |
|---|---|---|
| `tg-beacon` | Iran-side VPS | Sweeps HELLO source candidates from `--range`; accepts and prints every valid PROBE pair from any source, over any enabled protocol. |
| `tg-broker` | Outside VPS (e.g. Netherlands) | Accepts valid HELLO by content, prints `R A_i`, then sweeps PROBE source candidates from `--range` toward `R`, over every enabled protocol. |

## Wire protocol

Every authenticated payload is 68 bytes:

```
magic[8] = "TGBOOT03"
type         u8   (1 = HELLO, 2 = PROBE)
version      u8   (3)
reserved     u16  (0)
real_ip      u32  (network order — Iran node's real address)
src_spoof_ip u32  (network order — source IP actually on this packet)
timestamp    u64  (network order — unix seconds)
nonce        u64  (network order — random)
mac[32]           HMAC-SHA256 over the preceding 36 bytes
```

The receiver checks all of the content: magic, type, version, HMAC, timestamp
skew, `real_ip` (for PROBE), and that the observed wire source IP equals the
authenticated `src_spoof_ip` field. It does **not** require the source to be
in a configured allowlist or match a particular spoof candidate. Whichever
candidate makes it through the network is accepted.

## Preconditions (important)

This tool tests the first hop; it cannot create reachability that does not
exist:

1. **HELLO must be able to leave Iran and reach the broker.** The `--range`
   values on the beacon must include at least one source IP that the Iranian
   egress path allows to reach the broker IPv4. If the shutdown blocks the
   broker purely by destination IP, no source spoof will make HELLO arrive;
   that is outside this tool's scope.
2. **PROBE must be allowed into Iran.** The `--range` values on the broker
   must include at least one source IP that the Iranian ingress filter allows.
   Pick candidate CIDRs for an actually whitelisted service (e.g. GitHub
   ranges if GitHub is whitelisted). The tool discovers which candidates work.
3. **Both hosting providers must allow source address spoofing** (or at least
   not drop your spoofed packets).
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

All settings are command-line flags. There are no `.conf` files.

On the outside broker (Netherlands VPS):

```bash
sudo ./tg-broker \
    --range 140.82.112.0/20 \
    --range 140.82.113.0/24 \
    --proto all \
    --key-file psk.hex
```

```bash
sudo ./tg-beacon \
    --broker 198.51.100.10 \
    --real-ip 203.0.113.20 \
    --range <ARVAN_CDN_CIDR> \
    --range <ARVAN_CDN_CIDR_2> \
    --proto all \
    --key-file psk.hex
```

`--proto all` is the default and sends UDP, TCP SYN, and ICMP for every
candidate. Use `--proto udp`, `--proto tcp`, `--proto icmp`, or a comma list
such as `--proto tcp,icmp` on both sides to restrict the test (for example if
UDP is blocked during a shutdown). Both sides must enable overlapping
protocols and use the same `--icmp-id` for ICMP.

Replace the example addresses/ranges with your broker and Iran VPS addresses
and the actual candidate ranges you want to test. `--range` is repeatable and
accepts either a single IPv4 address or a CIDR. CIDRs exclude the network and
broadcast addresses (except `/31` and `/32`); overlapping ranges are
deduplicated. The target cap is 262,144 addresses per process.

Example output:

- Beacon (inbound candidates that arrived):
  ```
  203.0.113.20 140.82.112.5
  203.0.113.20 140.82.112.9
  ```
- Broker (egress candidates that arrived):
  ```
  203.0.113.20 185.143.232.17
  ```

## Common options

### `tg-beacon`

| Option | Default | Meaning |
|---|---|---|
| `--broker <ip>` | required | Broker IPv4 address |
| `--real-ip <ip>` | route lookup | Iran node's real IPv4 |
| `--range <ip/cidr>` | required, repeatable | Candidate HELLO source spoofs |
| `--proto <list>` / `-p` | `all` | Protocols: `udp,tcp,icmp` or `all` |
| `--icmp-id <n>` | `0x5447` | ICMP Echo identifier |
| `--hello-port <p>` | 44444 | Broker HELLO UDP/TCP port |
| `--probe-port <p>` | 44445 | Local PROBE UDP/TCP port |
| `--sport <p>` | 443 | Spoofed UDP/TCP source port |
| `--rate <pps>` | 500 | HELLO packet rate across protocols; 0 = unlimited |
| `--interval <secs>` | 1.0 | Pause between full range sweeps |
| `--timeout <secs>` | 60 | Collect for this long; 0 = forever |
| `--once` | off | Exit after the first verified pair |
| `--max-skew <secs>` | 300 | Allowed timestamp skew |
| `--iface <name>` | all | Capture interface |
| `--key-file <file>` | `psk.hex` | Shared HMAC key file |
| `-v` / `--verbose` | off | Diagnostics on stderr |

Beacon exits 0 if at least one verified PROBE arrived before timeout, else 1.
By default it prints every new pair and keeps collecting until timeout or
Ctrl+C. `--once` restores first-hit exit.

### `tg-broker`

| Option | Default | Meaning |
|---|---|---|
| `--range <ip/cidr>` | required, repeatable | Candidate PROBE source spoofs |
| `--proto <list>` / `-p` | `all` | Protocols: `udp,tcp,icmp` or `all` |
| `--icmp-id <n>` | `0x5447` | ICMP Echo identifier |
| `--hello-port <p>` | 44444 | HELLO receive UDP/TCP port |
| `--probe-port <p>` | 44445 | PROBE destination UDP/TCP port |
| `--sport <p>` | 443 | Spoofed UDP/TCP source port |
| `--rate <pps>` | 500 | PROBE packet rate across protocols; 0 = unlimited |
| `--probe-count <n>` | 1 | PROBEs per candidate per sweep |
| `--min-interval-ms <ms>` | 1000 | Min time between sweeps for same real IP |
| `--timeout <secs>` | 0 (forever) | Auto-exit after this long |
| `--once` | off | Exit after first valid HELLO (after its sweep) |
| `--max-skew <secs>` | 300 | Allowed timestamp skew |
| `--iface <name>` | all | Capture interface |
| `--key-file <file>` | `psk.hex` | Shared HMAC key file |
| `-v` / `--verbose` | off | Diagnostics on stderr |

The broker prints a pair for every new `(real_ip, hello_source_spoof)` it
receives. It rate-limits full PROBE sweeps per real IP to avoid flooding when
many HELLOs arrive. Use `--timeout` to stop it automatically, or Ctrl+C.

## Ports and filtering

Defaults are `hello_port = 44444`, `probe_port = 44445`, spoofed source port
`sport = 443`. UDP and TCP SYN modes use these ports; ICMP mode has no ports
and instead uses `--icmp-id` (default `0x5447`). If the shutdown also filters
ports, set `hello_port` and `probe_port` to a port that is permitted (for
example `443` on both sides). Both nodes must use matching ports and
`--icmp-id`.

## Testing locally

The protocol and crypto tests need no privileges:

```bash
make test
```

The tests cover SHA-256/HMAC vectors, message validation and replayed/tampered
packets, protocol-list parsing, UDP/TCP/ICMP packet building with checksum
verification and capture parsing.

A full end-to-end loopback test needs root:

```bash
sudo bash tests/loopback_test.sh
```

It adds `10.99.0.1`/`10.99.0.2` to `lo`, scans two HELLO source candidates
against a `/30` PROBE CIDR with all three protocols at once, checks
`--proto tcp`-only selection, and checks wrong-key rejection.

## Current limitations

- UDP, TCP SYN, and ICMP Echo are supported; payload is 68 bytes, no
  fragmentation handling.
- TCP mode uses a SYN packet carrying the payload after the 20-byte TCP header
  (no handshake). Some middleboxes may drop or rewrite such packets.
- ICMP mode uses Echo Request type 8; the destination kernel may emit normal
  Echo Replies to spoofed sources.
- Candidate ranges are capped at 262,144 addresses per process.
- HMAC-SHA256 uses a pre-shared key on both nodes; it is authentication, not a
  public-key signature.
- No encryption; only HMAC authentication. Payload is IP addresses and
  metadata, not secrets.
- No ACK from beacon to broker. The broker prints egress candidates it
  observed; the beacon prints ingress candidates it observed. The two outputs
  together show which spoofs worked in each direction.
- No replay cache beyond timestamp skew + per-real-IP sweep rate limit.
- Scanning sends one packet per candidate; with very large ranges and low
  `--rate`, a full sweep can take a long time.
