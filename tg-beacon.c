// tg-beacon.c — Iran-side bootstrap initiator / range scanner.
//
// CLI-only (no config file). It sends authenticated HELLO packets from every
// candidate source IP in the repeatable --range <ip|cidr> list, and accepts
// any PROBE whose content verifies (HMAC, type, real_ip, timestamp). It does
// NOT require a preconfigured probe source IP/CIDR.
//
// It prints one line for every new verified pair observed:
//
//     <real-ip> <spoofed-source-ip>
//
// By default it keeps collecting until --timeout (default 60s) or Ctrl+C and
// exits 0 if at least one pair arrived. Use --once to exit on the first pair.
//
// Build:  make
// Run:    sudo ./tg-beacon --broker 198.51.100.10 --real-ip 203.0.113.20
//             --range 185.143.232.0/24 --key-file psk.hex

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
    char   broker_ip[64];
    char   real_ip[64];
    char   iface[32];
    char   key_file[256];
    int    hello_port;
    int    probe_port;
    int    sport;
    int    protos;      // TG_P_* mask
    int    icmp_id;
    double rate;        // HELLO packets per second; 0 = unlimited
    double interval;    // pause between full range sweeps, seconds
    double timeout;     // total run time, seconds; 0 = forever
    long   max_skew;
    int    once;
    int    verbose;
    IpList ranges;      // candidate HELLO source IPs
} BeaconOpts;

static void print_usage(FILE *f) {
    fprintf(f,
        "Usage: tg-beacon [options]\n"
        "\n"
        "Iran-side bootstrap node. Sends HMAC-authenticated HELLO packets from\n"
        "candidate source IPs (--range IP/CIDR) to the broker and prints every\n"
        "verified PROBE pair REAL_IP SPOOFED_IP that arrives from any source.\n"
        "\n"
        "Options:\n"
        "  -b, --broker <ip>       broker IPv4 address (required)\n"
        "  -r, --real-ip <ip>      this host's real IPv4 (default: route lookup)\n"
        "      --range <ip/cidr>   candidate HELLO source spoof; repeatable\n"
        "                          (required; single IP or CIDR, e.g. 1.2.3.0/24)\n"
        "  -i, --iface <name>      capture interface (default: all interfaces)\n"
        "  -k, --key-file <file>   shared HMAC key file (default: psk.hex)\n"
        "      --hello-port <p>    broker HELLO UDP/TCP port    (default: 44444)\n"
        "      --probe-port <p>    local PROBE UDP/TCP port      (default: 44445)\n"
        "      --sport <p>         spoofed UDP/TCP source port   (default: 443)\n"
        "  -p, --proto <list>      protocols: udp,tcp,icmp / all (default: all)\n"
        "      --icmp-id <n>       ICMP echo identifier        (default: 0x5447)\n"
        "      --rate <pps>        HELLO packets/sec, 0=unlimited (default: 500)\n"
        "      --interval <secs>   pause between range sweeps   (default: 1.0)\n"
        "      --timeout <secs>    collect for this long; 0=forever (default: 60)\n"
        "      --max-skew <secs>   allowed timestamp skew       (default: 300)\n"
        "      --once              exit after first verified pair\n"
        "  -v, --verbose           diagnostics on stderr\n"
        "  -h, --help              show this help\n"
        "\n"
        "Output is one line per unique verified pair, nothing else on stdout:\n"
        "  203.0.113.20 140.82.112.3\n"
    );
}

static int parse_cli(int argc, char **argv, BeaconOpts *cfg) {
    static struct option opts[] = {
        { "broker",     required_argument, 0, 'b' },
        { "real-ip",    required_argument, 0, 'r' },
        { "range",      required_argument, 0, 1001 },
        { "iface",      required_argument, 0, 'i' },
        { "key-file",   required_argument, 0, 'k' },
        { "hello-port", required_argument, 0, 1002 },
        { "probe-port", required_argument, 0, 1003 },
        { "sport",      required_argument, 0, 1004 },
        { "rate",       required_argument, 0, 1005 },
        { "interval",   required_argument, 0, 1006 },
        { "timeout",    required_argument, 0, 1007 },
        { "max-skew",   required_argument, 0, 1008 },
        { "once",       no_argument,       0, 1009 },
        { "icmp-id",    required_argument, 0, 1010 },
        { "proto",      required_argument, 0, 'p' },
        { "verbose",    no_argument,       0, 'v' },
        { "help",       no_argument,       0, 'h' },
        { 0, 0, 0, 0 },
    };

    optind = 1;
    int ch;
    while ((ch = getopt_long(argc, argv, "b:r:i:k:p:vh", opts, NULL)) != -1) {
        switch (ch) {
            case 'b': strncpy(cfg->broker_ip, optarg, sizeof(cfg->broker_ip) - 1); break;
            case 'r': strncpy(cfg->real_ip, optarg, sizeof(cfg->real_ip) - 1); break;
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
            case 1010: cfg->icmp_id = (int) strtol(optarg, NULL, 0); break;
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
            case 1006: cfg->interval = atof(optarg); break;
            case 1007: cfg->timeout = atof(optarg); break;
            case 1008: cfg->max_skew = atol(optarg); break;
            case 1009: cfg->once = 1; break;
            default: return -1;
        }
    }
    return 0;
}

static int valid_port(int p) { return p > 0 && p <= 65535; }

int main(int argc, char **argv) {
    BeaconOpts cfg;
    memset(&cfg, 0, sizeof(cfg));
    strncpy(cfg.key_file, "psk.hex", sizeof(cfg.key_file) - 1);
    cfg.hello_port = 44444;
    cfg.probe_port = 44445;
    cfg.sport = 443;
    cfg.protos = TG_P_ALL;
    cfg.icmp_id = 0x5447;
    cfg.rate = 500.0;
    cfg.interval = 1.0;
    cfg.timeout = 60.0;
    cfg.max_skew = 300;

    if (parse_cli(argc, argv, &cfg) < 0) { print_usage(stderr); return 1; }

    if (!cfg.broker_ip[0]) { fprintf(stderr, "[!] --broker is required\n"); return 1; }
    if (cfg.ranges.n == 0) {
        fprintf(stderr, "[!] at least one --range <ip|cidr> is required\n");
        return 1;
    }
    ip_list_sort_unique(&cfg.ranges);

    uint32_t broker_ip, real_ip;
    if (parse_ipv4(cfg.broker_ip, &broker_ip) < 0) {
        fprintf(stderr, "[!] bad broker IPv4: %s\n", cfg.broker_ip); return 1;
    }
    if (!cfg.real_ip[0]) {
        if (route_source_ip(broker_ip, cfg.hello_port, cfg.real_ip, sizeof(cfg.real_ip)) != 0) {
            fprintf(stderr, "[!] could not auto-detect real IP; pass --real-ip\n");
            return 1;
        }
    }
    if (parse_ipv4(cfg.real_ip, &real_ip) < 0 || !is_plausible_unicast(real_ip)) {
        fprintf(stderr, "[!] bad real IPv4: %s\n", cfg.real_ip); return 1;
    }
    if (!valid_port(cfg.hello_port) || !valid_port(cfg.probe_port) ||
        !valid_port(cfg.sport)) {
        fprintf(stderr, "[!] ports must be 1..65535\n"); return 1;
    }
    if (cfg.rate < 0) { fprintf(stderr, "[!] --rate must be >= 0\n"); return 1; }
    if (cfg.interval < 0) { fprintf(stderr, "[!] --interval must be >= 0\n"); return 1; }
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
        char rs[INET_ADDRSTRLEN], ps[64];
        proto_mask_str(cfg.protos, ps, sizeof(ps));
        fprintf(stderr, "[*] tg-beacon starting\n");
        fprintf(stderr, "[*] real %s  broker %s:%d  HELLO sources %zu  PROBE listen udp/%d\n",
                fmt_ip(real_ip, rs, sizeof(rs)), cfg.broker_ip, cfg.hello_port,
                cfg.ranges.n, cfg.probe_port);
        fprintf(stderr, "[*] protocols %s  icmp_id 0x%x  rate %.0f pps  interval %.2fs  timeout %.0fs  iface=%s\n",
                ps, cfg.icmp_id, cfg.rate, cfg.interval, cfg.timeout,
                cfg.iface[0] ? cfg.iface : "any");
        if (cfg.ranges.n <= 8) {
            for (size_t i = 0; i < cfg.ranges.n; i++) {
                fprintf(stderr, "[*]   HELLO source %s\n",
                        fmt_ip(cfg.ranges.ips[i], rs, sizeof(rs)));
            }
        }
    }

    double start = mono_now();
    double deadline = cfg.timeout > 0 ? start + cfg.timeout : 0.0;
    double pause_until = 0.0;
    double next_send = 0.0;
    size_t idx = 0;
    int got = 0;

    while (running) {
        double now = mono_now();
        if (deadline > 0 && now >= deadline) break;

        if (idx >= cfg.ranges.n) {
            idx = 0;
            pause_until = now + cfg.interval;
        }
        if (now >= pause_until && now >= next_send) {
            uint32_t src = cfg.ranges.ips[idx++];
            struct tg_msg msg;
            tg_msg_build(&msg, TG_TYPE_HELLO, real_ip, src,
                         (uint64_t) time(NULL), rand_u64(), key, keylen);

            static const int proto_bits[3] = { TG_P_UDP, TG_P_TCP, TG_P_ICMP };
            static const char *proto_names[3] = { "udp", "tcp", "icmp" };
            for (int pi = 0; pi < 3; pi++) {
                if (!(cfg.protos & proto_bits[pi])) continue;
                int sent = send_spoof_packet(raw_fd, proto_bits[pi],
                                             src, broker_ip,
                                             (uint16_t) cfg.sport,
                                             (uint16_t) cfg.hello_port,
                                             (uint16_t) cfg.icmp_id,
                                             &msg, sizeof(msg));
                if (sent < 0) {
                    if (cfg.verbose) {
                        char ss[INET_ADDRSTRLEN], bs[INET_ADDRSTRLEN];
                        fprintf(stderr, "[!] send HELLO via %s %s -> %s failed: %s\n",
                                proto_names[pi],
                                fmt_ip(src, ss, sizeof(ss)),
                                fmt_ip(broker_ip, bs, sizeof(bs)),
                                strerror(errno));
                    }
                } else if (cfg.verbose) {
                    char ss[INET_ADDRSTRLEN], bs[INET_ADDRSTRLEN];
                    if (proto_bits[pi] == TG_P_ICMP) {
                        fprintf(stderr, "[*] sent HELLO via icmp src %s -> %s (%d bytes)\n",
                                fmt_ip(src, ss, sizeof(ss)),
                                fmt_ip(broker_ip, bs, sizeof(bs)), sent);
                    } else {
                        fprintf(stderr, "[*] sent HELLO via %s src %s:%d -> %s:%d (%d bytes)\n",
                                proto_names[pi],
                                fmt_ip(src, ss, sizeof(ss)), cfg.sport,
                                fmt_ip(broker_ip, bs, sizeof(bs)), cfg.hello_port, sent);
                    }
                }
                if (cfg.rate > 0) sleep_seconds(1.0 / cfg.rate);
            }
            next_send = mono_now();
        }

        double now2 = mono_now();
        double next_evt;
        if (idx >= cfg.ranges.n) {
            next_evt = pause_until;
        } else {
            next_evt = next_send > pause_until ? next_send : pause_until;
        }
        if (next_evt > now2 + 0.05) next_evt = now2 + 0.05;
        double wait = next_evt - now2;
        int poll_ms = wait <= 0 ? 0 : (int) (wait * 1000.0);
        if (poll_ms > 50) poll_ms = 50;

        struct pollfd pfd;
        pfd.fd = cap_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, poll_ms);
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
                matches = (cfg.protos & TG_P_UDP) && v.dport == cfg.probe_port;
            } else if (v.ip_proto == 6) {
                matches = (cfg.protos & TG_P_TCP) && (v.tcp_flags & 0x02) &&
                          v.dport == cfg.probe_port;
            } else if (v.ip_proto == 1) {
                matches = (cfg.protos & TG_P_ICMP) && v.icmp_type == 8 &&
                          (cfg.icmp_id == 0 || v.icmp_id == (uint16_t) cfg.icmp_id);
            }
            if (!matches) continue;
            if (v.payload_len != sizeof(struct tg_msg)) continue;

            struct tg_msg msg;
            memcpy(&msg, v.payload, sizeof(msg));
            const char *why = NULL;
            if (tg_msg_verify(&msg, key, keylen, TG_TYPE_PROBE, real_ip,
                              v.src_ip, time(NULL), cfg.max_skew, &why) != 0) {
                if (cfg.verbose) {
                    char src[INET_ADDRSTRLEN];
                    fprintf(stderr, "[~] rejected packet from %s: %s\n",
                            fmt_ip(v.src_ip, src, sizeof(src)), why ? why : "?");
                }
                continue;
            }
            if (!is_plausible_unicast(msg.src_spoof_ip)) {
                if (cfg.verbose) fprintf(stderr, "[~] rejected non-unicast PROBE source\n");
                continue;
            }
            if (cfg.verbose) {
                char src[INET_ADDRSTRLEN];
                fprintf(stderr, "[*] verified PROBE via %s from %s\n",
                        ip_proto_name(v.ip_proto),
                        fmt_ip(msg.src_spoof_ip, src, sizeof(src)));
            }

            if (tg_seen_add(seen, TG_SEEN_CAP, real_ip, msg.src_spoof_ip)) {
                char rs[INET_ADDRSTRLEN], ss[INET_ADDRSTRLEN];
                fmt_ip(real_ip, rs, sizeof(rs));
                fmt_ip(msg.src_spoof_ip, ss, sizeof(ss));
                printf("%s %s\n", rs, ss);
                fflush(stdout);
                got = 1;
                if (cfg.once) {
                    free(seen);
                    ip_list_free(&cfg.ranges);
                    close(cap_fd);
                    close(raw_fd);
                    return 0;
                }
            }
        }
    }

    free(seen);
    ip_list_free(&cfg.ranges);
    close(cap_fd);
    close(raw_fd);
    if (!got) {
        fprintf(stderr, "[!] no verified PROBE received\n");
        return 1;
    }
    return 0;
}
