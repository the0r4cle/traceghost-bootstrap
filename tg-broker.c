// tg-broker.c — outside (e.g. Netherlands VPS) bootstrap listener / range scanner.
//
// CLI-only (no config file). It captures HELLO packets and accepts any HELLO
// whose content verifies (HMAC, type, timestamp, wire source == authenticated
// src_spoof_ip). It does NOT require the source to belong to a preconfigured
// list. On every new valid pair it prints:
//
//     <real-ip> <hello-source-spoof-ip>
//
// Then, rate-limited per real IP, it sends PROBE packets from every candidate
// source IP in its repeatable --range <ip|cidr> list. The beacon accepts a
// PROBE by content, and prints whichever inbound source spoofs actually arrive.
//
// Build:  make
// Run:    sudo ./tg-broker --range 140.82.112.0/24 --key-file psk.hex

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "crypto.h"
#include "proto.h"

static volatile sig_atomic_t running = 1;
static void on_sigint(int sig) { (void) sig; running = 0; }

typedef struct {
    char   iface[32];
    char   key_file[256];
    int    hello_port;
    int    probe_port;
    int    sport;
    int    protos;          // TG_P_* mask
    int    icmp_id;
    double rate;            // PROBE packets per second; 0 = unlimited
    int    probe_count;     // PROBEs per candidate per sweep
    long   min_interval_ms; // min time between sweeps for same real IP
    double timeout;         // total run time, seconds; 0 = forever
    long   max_skew;
    int    once;
    int    verbose;
    IpList ranges;          // candidate PROBE source IPs
} BrokerOpts;

static void print_usage(FILE *f) {
    fprintf(f,
        "Usage: tg-broker [options]\n"
        "\n"
        "Outside listener. Captures HMAC-authenticated HELLO packets, learns the\n"
        "real IP, prints REAL_IP HELLO_SPOOF_IP, then sends PROBE packets from\n"
        "every candidate source IP in --range. Accepts any source by packet content.\n"
        "\n"
        "Options:\n"
        "  -i, --iface <name>          capture interface (default: all interfaces)\n"
        "  -k, --key-file <file>       shared HMAC key file (default: psk.hex)\n"
        "      --range <ip/cidr>       candidate PROBE source spoof; repeatable\n"
        "                              (required; single IP or CIDR)\n"
        "      --hello-port <p>        UDP/TCP port to receive HELLO on (default: 44444)\n"
        "      --probe-port <p>        UDP/TCP port probes are sent to  (default: 44445)\n"
        "      --sport <p>             spoofed UDP/TCP source port     (default: 443)\n"
        "  -p, --proto <list>          protocols: udp,tcp,icmp / all (default: all)\n"
        "      --icmp-id <n>           ICMP echo identifier        (default: 0x5447)\n"
        "      --rate <pps>            PROBE send rate, 0=unlimited  (default: 500)\n"
        "      --probe-count <n>       probes per candidate/sweep    (default: 1)\n"
        "      --min-interval-ms <ms>  per-real-IP sweep rate limit  (default: 1000)\n"
        "      --timeout <secs>        run for this long; 0=forever   (default: 0)\n"
        "      --max-skew <secs>       allowed timestamp skew        (default: 300)\n"
        "      --once                  exit after first valid HELLO\n"
        "  -v, --verbose               diagnostics on stderr\n"
        "  -h, --help                  show this help\n"
        "\n"
        "Output is one line per new valid pair, nothing else on stdout:\n"
        "  203.0.113.20 185.143.232.5\n"
    );
}

static int parse_cli(int argc, char **argv, BrokerOpts *cfg) {
    static struct option opts[] = {
        { "iface",           required_argument, 0, 'i' },
        { "key-file",        required_argument, 0, 'k' },
        { "range",           required_argument, 0, 1001 },
        { "hello-port",      required_argument, 0, 1002 },
        { "probe-port",      required_argument, 0, 1003 },
        { "sport",           required_argument, 0, 1004 },
        { "rate",            required_argument, 0, 1005 },
        { "probe-count",     required_argument, 0, 1006 },
        { "min-interval-ms", required_argument, 0, 1007 },
        { "timeout",         required_argument, 0, 1008 },
        { "max-skew",        required_argument, 0, 1009 },
        { "once",            no_argument,       0, 1010 },
        { "icmp-id",         required_argument, 0, 1011 },
        { "proto",           required_argument, 0, 'p' },
        { "verbose",         no_argument,       0, 'v' },
        { "help",            no_argument,       0, 'h' },
        { 0, 0, 0, 0 },
    };

    optind = 1;
    int ch;
    while ((ch = getopt_long(argc, argv, "i:k:p:vh", opts, NULL)) != -1) {
        switch (ch) {
            case 'i': strncpy(cfg->iface, optarg, sizeof(cfg->iface) - 1); break;
            case 'k': strncpy(cfg->key_file, optarg, sizeof(cfg->key_file) - 1); break;
            case 'p': {
                int m = parse_proto_mask(optarg);
                if (m < 0) {
                    fprintf(stderr, "[!] bad --proto '%s' (use udp,tcp,icmp or all)\n", optarg);
                    return -1;
                }
                cfg->protos = m;
                break;
            }
            case 1011: cfg->icmp_id = (int) strtol(optarg, NULL, 0); break;
            case 'v': cfg->verbose = 1; break;
            case 'h': print_usage(stdout); exit(0);
            case 1001: {
                int rr = ip_list_add_spec(&cfg->ranges, optarg);
                if (rr == -1) {
                    fprintf(stderr, "[!] bad --range '%s' (expected IP or CIDR)\n", optarg);
                    return -1;
                }
                if (rr == -2) {
                    fprintf(stderr, "[!] --range '%s' exceeds target cap (%d)\n",
                            optarg, TG_MAX_TARGETS);
                    return -1;
                }
                if (rr == -3) { fprintf(stderr, "[!] out of memory adding range\n"); return -1; }
                break;
            }
            case 1002: cfg->hello_port = atoi(optarg); break;
            case 1003: cfg->probe_port = atoi(optarg); break;
            case 1004: cfg->sport = atoi(optarg); break;
            case 1005: cfg->rate = atof(optarg); break;
            case 1006: cfg->probe_count = atoi(optarg); break;
            case 1007: cfg->min_interval_ms = atol(optarg); break;
            case 1008: cfg->timeout = atof(optarg); break;
            case 1009: cfg->max_skew = atol(optarg); break;
            case 1010: cfg->once = 1; break;
            default: return -1;
        }
    }
    return 0;
}

static int valid_port(int p) { return p > 0 && p <= 65535; }

typedef struct { uint32_t real_ip; double last; } RateSlot;

static RateSlot *rate_slot(RateSlot *tab, int n, uint32_t real_ip) {
    RateSlot *oldest = &tab[0];
    for (int i = 0; i < n; i++) {
        if (tab[i].real_ip == real_ip) return &tab[i];
        if (tab[i].last < oldest->last) oldest = &tab[i];
    }
    return oldest;
}

int main(int argc, char **argv) {
    BrokerOpts cfg;
    memset(&cfg, 0, sizeof(cfg));
    strncpy(cfg.key_file, "psk.hex", sizeof(cfg.key_file) - 1);
    cfg.hello_port = 44444;
    cfg.probe_port = 44445;
    cfg.sport = 443;
    cfg.protos = TG_P_ALL;
    cfg.icmp_id = 0x5447;
    cfg.rate = 500.0;
    cfg.probe_count = 1;
    cfg.min_interval_ms = 1000;
    cfg.timeout = 0.0;
    cfg.max_skew = 300;

    if (parse_cli(argc, argv, &cfg) < 0) { print_usage(stderr); return 1; }

    if (cfg.ranges.n == 0) {
        fprintf(stderr, "[!] at least one --range <ip|cidr> is required\n");
        return 1;
    }
    ip_list_sort_unique(&cfg.ranges);

    if (!valid_port(cfg.hello_port) || !valid_port(cfg.probe_port) ||
        !valid_port(cfg.sport)) {
        fprintf(stderr, "[!] ports must be 1..65535\n"); return 1;
    }
    if (cfg.rate < 0) { fprintf(stderr, "[!] --rate must be >= 0\n"); return 1; }
    if (cfg.probe_count <= 0) { fprintf(stderr, "[!] --probe-count must be > 0\n"); return 1; }
    if (cfg.min_interval_ms < 0) { fprintf(stderr, "[!] --min-interval-ms must be >= 0\n"); return 1; }
    if (cfg.timeout < 0) { fprintf(stderr, "[!] --timeout must be >= 0\n"); return 1; }
    if (cfg.icmp_id < 0 || cfg.icmp_id > 65535) {
        fprintf(stderr, "[!] --icmp-id must be 0..65535\n"); return 1;
    }

    uint8_t key[64];
    size_t keylen = 0;
    int kr = load_key_file(cfg.key_file, key, sizeof(key), &keylen);
    if (kr != 0) {
        fprintf(stderr, "[!] cannot load key file '%s' (error %d); "
                        "create one with: openssl rand -hex 32 > %s\n",
                cfg.key_file, kr, cfg.key_file);
        return 1;
    }

    int raw_fd = open_raw_send();
    if (raw_fd < 0) { perror("raw socket (need root/CAP_NET_RAW)"); return 1; }
    int cap_fd = open_capture(cfg.iface, 16 * 1024 * 1024);
    if (cap_fd < 0) { perror("capture socket (need root/CAP_NET_RAW)"); close(raw_fd); return 1; }

    TgSeenPair *seen = calloc(TG_SEEN_CAP, sizeof(*seen));
    if (!seen) { fprintf(stderr, "[!] out of memory\n"); return 1; }

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    if (cfg.verbose) {
        char ps[64];
        proto_mask_str(cfg.protos, ps, sizeof(ps));
        fprintf(stderr, "[*] tg-broker listening for HELLO on udp/tcp/%d + icmp-id 0x%x (iface=%s)\n",
                cfg.hello_port, cfg.icmp_id, cfg.iface[0] ? cfg.iface : "any");
        fprintf(stderr, "[*] protocols %s\n", ps);
        fprintf(stderr, "[*] PROBE source candidates: %zu  -> udp/tcp/%d  icmp-id 0x%x  rate %.0f pps  count %d\n",
                cfg.ranges.n, cfg.probe_port, cfg.icmp_id, cfg.rate, cfg.probe_count);
        fprintf(stderr, "[*] HELLO accepted by content only; printing REAL_IP HELLO_SPOOF_IP\n");
        if (cfg.timeout > 0) fprintf(stderr, "[*] timeout %.0fs\n", cfg.timeout);
        if (cfg.ranges.n <= 8) {
            char ss[INET_ADDRSTRLEN];
            for (size_t i = 0; i < cfg.ranges.n; i++) {
                fprintf(stderr, "[*]   PROBE source %s\n",
                        fmt_ip(cfg.ranges.ips[i], ss, sizeof(ss)));
            }
        }
    }

    double start = mono_now();
    double deadline = cfg.timeout > 0 ? start + cfg.timeout : 0.0;
    int got_hello = 0;
    int done = 0;
    RateSlot rates[256];
    memset(rates, 0, sizeof(rates));

    while (running && !done) {
        if (deadline > 0 && mono_now() >= deadline) break;

        struct pollfd pfd;
        pfd.fd = cap_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (pr == 0) continue;

        for (;;) {
            uint8_t buf[65536];
            struct sockaddr_ll sll;
            socklen_t slen = sizeof(sll);
            ssize_t n = recvfrom(cap_fd, buf, sizeof(buf), 0,
                                 (struct sockaddr *) &sll, &slen);
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                break;
            }
            if (sll.sll_pkttype == PACKET_OUTGOING) continue;

            struct pkt_view v;
            if (parse_frame_packet(buf, (size_t) n, &v) != 0) continue;
            int matches = 0;
            if (v.ip_proto == 17) {
                matches = (cfg.protos & TG_P_UDP) && v.dport == cfg.hello_port;
            } else if (v.ip_proto == 6) {
                matches = (cfg.protos & TG_P_TCP) && (v.tcp_flags & 0x02) &&
                          v.dport == cfg.hello_port;
            } else if (v.ip_proto == 1) {
                matches = (cfg.protos & TG_P_ICMP) && v.icmp_type == 8 &&
                          (cfg.icmp_id == 0 || v.icmp_id == (uint16_t) cfg.icmp_id);
            }
            if (!matches) continue;
            if (v.payload_len != sizeof(struct tg_msg)) continue;

            struct tg_msg msg;
            memcpy(&msg, v.payload, sizeof(msg));
            const char *why = NULL;
            if (tg_msg_verify(&msg, key, keylen, TG_TYPE_HELLO, 0, v.src_ip,
                              time(NULL), cfg.max_skew, &why) != 0) {
                if (cfg.verbose) {
                    char src[INET_ADDRSTRLEN];
                    fprintf(stderr, "[~] rejected HELLO from %s: %s\n",
                            fmt_ip(v.src_ip, src, sizeof(src)), why ? why : "?");
                }
                continue;
            }
            if (!is_plausible_unicast(msg.real_ip) ||
                !is_plausible_unicast(msg.src_spoof_ip)) {
                if (cfg.verbose) fprintf(stderr, "[~] rejected non-unicast address in HELLO\n");
                continue;
            }
            got_hello = 1;
            if (cfg.verbose) {
                char src[INET_ADDRSTRLEN];
                fprintf(stderr, "[*] verified HELLO via %s from %s\n",
                        ip_proto_name(v.ip_proto),
                        fmt_ip(msg.src_spoof_ip, src, sizeof(src)));
            }

            // Print the pair that actually arrived at the broker: the real IP
            // carried inside, and the HELLO source spoof that made it here.
            if (tg_seen_add(seen, TG_SEEN_CAP, msg.real_ip, msg.src_spoof_ip)) {
                char rs[INET_ADDRSTRLEN], ss[INET_ADDRSTRLEN];
                fmt_ip(msg.real_ip, rs, sizeof(rs));
                fmt_ip(msg.src_spoof_ip, ss, sizeof(ss));
                printf("%s %s\n", rs, ss);
                fflush(stdout);
            }

            double now = mono_now();
            RateSlot *slot = rate_slot(rates, 256, msg.real_ip);
            int allow_sweep = 1;
            if (slot->real_ip == msg.real_ip &&
                (now - slot->last) * 1000.0 < (double) cfg.min_interval_ms) {
                allow_sweep = 0;
                if (cfg.verbose) fprintf(stderr, "[~] rate-limited PROBE sweep for this real IP\n");
            }
            if (allow_sweep) {
                slot->real_ip = msg.real_ip;
                slot->last = now;

                if (cfg.verbose) {
                    char rs[INET_ADDRSTRLEN], hs[INET_ADDRSTRLEN];
                    fprintf(stderr, "[*] valid HELLO real=%s hello_spoof=%s; "
                                    "sweeping %zu PROBE source candidates\n",
                            fmt_ip(msg.real_ip, rs, sizeof(rs)),
                            fmt_ip(msg.src_spoof_ip, hs, sizeof(hs)),
                            cfg.ranges.n);
                }

                static const int proto_bits[3] = { TG_P_UDP, TG_P_TCP, TG_P_ICMP };
                static const char *proto_names[3] = { "udp", "tcp", "icmp" };
                for (size_t i = 0; i < cfg.ranges.n && running && !done; i++) {
                    uint32_t spoof_ip = cfg.ranges.ips[i];
                    for (int k = 0; k < cfg.probe_count; k++) {
                        if (!running) break;
                        if (deadline > 0 && mono_now() >= deadline) { done = 1; break; }
                        struct tg_msg probe;
                        tg_msg_build(&probe, TG_TYPE_PROBE, msg.real_ip, spoof_ip,
                                     (uint64_t) time(NULL), rand_u64(), key, keylen);
                        for (int pi = 0; pi < 3; pi++) {
                            if (!(cfg.protos & proto_bits[pi])) continue;
                            int sent = send_spoof_packet(raw_fd, proto_bits[pi],
                                                         spoof_ip, msg.real_ip,
                                                         (uint16_t) cfg.sport,
                                                         (uint16_t) cfg.probe_port,
                                                         (uint16_t) cfg.icmp_id,
                                                         &probe, sizeof(probe));
                            if (sent < 0) {
                                if (cfg.verbose) {
                                    char rs[INET_ADDRSTRLEN], ss[INET_ADDRSTRLEN];
                                    fprintf(stderr, "[!] send PROBE via %s %s -> %s failed: %s\n",
                                            proto_names[pi],
                                            fmt_ip(spoof_ip, ss, sizeof(ss)),
                                            fmt_ip(msg.real_ip, rs, sizeof(rs)),
                                            strerror(errno));
                                }
                            } else if (cfg.verbose) {
                                char rs[INET_ADDRSTRLEN], ss[INET_ADDRSTRLEN];
                                if (proto_bits[pi] == TG_P_ICMP) {
                                    fprintf(stderr, "[*] sent PROBE via icmp src %s -> %s (%d bytes)\n",
                                            fmt_ip(spoof_ip, ss, sizeof(ss)),
                                            fmt_ip(msg.real_ip, rs, sizeof(rs)), sent);
                                } else {
                                    fprintf(stderr, "[*] sent PROBE via %s src %s:%d -> %s:%d (%d bytes)\n",
                                            proto_names[pi],
                                            fmt_ip(spoof_ip, ss, sizeof(ss)), cfg.sport,
                                            fmt_ip(msg.real_ip, rs, sizeof(rs)),
                                            cfg.probe_port, sent);
                                }
                            }
                            if (cfg.rate > 0) sleep_seconds(1.0 / cfg.rate);
                        }
                    }
                }
            }

            if (cfg.once) {
                done = 1;
                break;
            }
        }
    }

    free(seen);
    ip_list_free(&cfg.ranges);
    close(cap_fd);
    close(raw_fd);
    if (!got_hello && cfg.timeout > 0) {
        fprintf(stderr, "[!] timeout without any valid HELLO\n");
        return 1;
    }
    return 0;
}
