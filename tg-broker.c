// tg-broker.c — outside (e.g. Netherlands VPS) bootstrap listener.
//
// Captures HELLO packets arriving on the configured UDP port, verifies the
// HMAC and timestamp, then automatically sends authenticated PROBE packets
// back to the real IP. The HELLO arrives from the beacon's egress spoof
// (e.g. an Arvan CDN IP); the PROBE is sent from the inbound spoof requested
// by the HELLO or from a configured override (e.g. a GitHub IP).
//
// On each valid pair it prints exactly:
//
//     <real-ip> <inbound-spoofed-ip>
//
// and continues sending probes for as long as HELLOs keep arriving.
//
// Build:  make
// Run:    sudo ./tg-broker --key-file psk.hex --probe-spoof-ip 140.82.112.3

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "common.h"
#include "config.h"
#include "crypto.h"
#include "proto.h"

static volatile sig_atomic_t running = 1;
static void on_sigint(int sig) { (void) sig; running = 0; }

static void print_usage(FILE *f) {
    fprintf(f,
        "Usage: tg-broker [options]\n"
        "\n"
        "Outside listener. Captures HMAC-authenticated HELLO packets, verifies\n"
        "the source spoof used toward the broker, learns the real IP, then sends\n"
        "spoofed-source PROBE packets back to it. On each valid pair prints:\n"
        "  REAL_IP SPOOFED_IP\n"
        "\n"
        "Options:\n"
        "  -c, --config <file>          INI config (default: tg-broker.conf)\n"
        "  -i, --iface <name>           capture interface (default: all interfaces)\n"
        "  -k, --key-file <file>        shared HMAC key file (default: psk.hex)\n"
        "      --hello-port <p>         UDP port to receive HELLO on   (default: 44444)\n"
        "      --probe-port <p>         UDP port probes are sent to    (default: 44445)\n"
        "      --sport <p>              spoofed UDP source port       (default: 443)\n"
        "      --max-skew <secs>        allowed timestamp skew        (default: 300)\n"
        "      --probe-count <n>        probes per spoof IP per HELLO (default: 3)\n"
        "      --probe-interval-ms <ms> spacing between probes        (default: 150)\n"
        "      --min-interval-ms <ms>   per-real-IP HELLO rate limit  (default: 1000)\n"
        "      --probe-spoof-ip <ip>    source IP for PROBE; repeatable\n"
        "                               (default: use probe_spoof_ip from HELLO,\n"
        "                               e.g. GitHub IP requested by the beacon)\n"
        "      --once                   exit after the first valid HELLO\n"
        "  -v, --verbose                diagnostics on stderr\n"
        "  -h, --help                   show this help\n"
        "\n"
        "Output is one line per pair, nothing else on stdout:\n"
        "  203.0.113.20 140.82.112.3\n"
    );
}

static int parse_cli(int argc, char **argv, BrokerCfg *cfg) {
    static struct option opts[] = {
        { "config",            required_argument, 0, 'c' },
        { "iface",             required_argument, 0, 'i' },
        { "key-file",          required_argument, 0, 'k' },
        { "hello-port",        required_argument, 0, 1001 },
        { "probe-port",        required_argument, 0, 1002 },
        { "sport",             required_argument, 0, 1003 },
        { "max-skew",          required_argument, 0, 1004 },
        { "probe-count",       required_argument, 0, 1005 },
        { "probe-interval-ms", required_argument, 0, 1006 },
        { "min-interval-ms",   required_argument, 0, 1007 },
        { "probe-spoof-ip",    required_argument, 0, 1008 },
        { "once",              no_argument,       0, 1009 },
        { "verbose",           no_argument,       0, 'v' },
        { "help",              no_argument,       0, 'h' },
        { 0, 0, 0, 0 },
    };

    const char *cfg_path = "tg-broker.conf";
    int explicit_cfg = 0;

    optind = 1;
    int ch;
    while ((ch = getopt_long(argc, argv, "c:i:k:vh", opts, NULL)) != -1) {
        if (ch == 'c') { cfg_path = optarg; explicit_cfg = 1; }
        else if (ch == 'h') { print_usage(stdout); exit(0); }
    }
    load_broker_cfg(cfg_path, explicit_cfg, cfg);

    int cli_spoof = 0;
    optind = 1;
    while ((ch = getopt_long(argc, argv, "c:i:k:vh", opts, NULL)) != -1) {
        switch (ch) {
            case 'c': case 'h': break;
            case 'v': cfg->verbose = 1; break;
            case 'i': cfg_copy(cfg->iface, sizeof(cfg->iface), optarg); break;
            case 'k': cfg_copy(cfg->key_file, sizeof(cfg->key_file), optarg); break;
            case 1001: cfg->hello_port = atoi(optarg); break;
            case 1002: cfg->probe_port = atoi(optarg); break;
            case 1003: cfg->sport = atoi(optarg); break;
            case 1004: cfg->max_skew = atol(optarg); break;
            case 1005: cfg->probe_count = atoi(optarg); break;
            case 1006: cfg->probe_interval_ms = atoi(optarg); break;
            case 1007: cfg->min_interval_ms = atoi(optarg); break;
            case 1008:
                if (!cli_spoof) { cfg->n_probe_spoof = 0; cli_spoof = 1; }
                broker_add_probe_spoof(cfg, optarg);
                break;
            case 1009: cfg->once = 1; break;
            default: return -1;
        }
    }
    return 0;
}

static int valid_port(int p) { return p > 0 && p <= 65535; }

typedef struct { uint32_t real_ip, spoof_ip; } Pair;
typedef struct { uint32_t real_ip; double last; } RateSlot;

static int pair_seen(const Pair *seen, int n, uint32_t real_ip, uint32_t spoof_ip) {
    for (int i = 0; i < n; i++)
        if (seen[i].real_ip == real_ip && seen[i].spoof_ip == spoof_ip) return 1;
    return 0;
}

static RateSlot *rate_slot(RateSlot *tab, int n, uint32_t real_ip) {
    RateSlot *oldest = &tab[0];
    for (int i = 0; i < n; i++) {
        if (tab[i].real_ip == real_ip) return &tab[i];
        if (tab[i].last < oldest->last) oldest = &tab[i];
    }
    return oldest;
}

int main(int argc, char **argv) {
    BrokerCfg cfg;
    broker_defaults(&cfg);
    if (parse_cli(argc, argv, &cfg) < 0) { print_usage(stderr); return 1; }

    if (!valid_port(cfg.hello_port) || !valid_port(cfg.probe_port) ||
        !valid_port(cfg.sport)) {
        fprintf(stderr, "[!] ports must be 1..65535\n"); return 1;
    }
    if (cfg.probe_count <= 0) { fprintf(stderr, "[!] probe-count must be > 0\n"); return 1; }
    if (cfg.probe_interval_ms < 0 || cfg.min_interval_ms < 0) {
        fprintf(stderr, "[!] intervals must be >= 0\n"); return 1;
    }

    uint32_t probe_list[MAX_SPOOF_IPS];
    int n_probe_spoof = 0;
    for (int i = 0; i < cfg.n_probe_spoof; i++) {
        uint32_t ip;
        if (parse_ipv4(cfg.probe_spoof_ip[i], &ip) < 0 || ip == 0) {
            fprintf(stderr, "[!] bad --probe-spoof-ip: %s\n", cfg.probe_spoof_ip[i]);
            return 1;
        }
        probe_list[n_probe_spoof++] = ip;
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

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    if (cfg.verbose) {
        fprintf(stderr, "[*] tg-broker listening for HELLO on udp/%d (iface=%s)\n",
                cfg.hello_port, cfg.iface[0] ? cfg.iface : "any");
        if (n_probe_spoof) {
            fprintf(stderr, "[*] PROBE source spoof(s): %d configured override(s)\n",
                    n_probe_spoof);
        } else {
            fprintf(stderr, "[*] PROBE source spoof: probe_spoof_ip requested in each HELLO\n");
        }
    }

    Pair seen[1024];
    int nseen = 0;
    RateSlot rates[256];
    memset(rates, 0, sizeof(rates));

    while (running) {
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

            struct udp_view v;
            if (parse_frame_udp(buf, (size_t) n, &v) != 0) continue;
            if (v.dport != cfg.hello_port) continue;
            if (v.payload_len != sizeof(struct tg_msg)) continue;

            struct tg_msg msg;
            memcpy(&msg, v.payload, sizeof(msg));
            const char *why = NULL;
            if (tg_msg_verify(&msg, key, keylen, TG_TYPE_HELLO, 0, 0, v.src_ip,
                              time(NULL), cfg.max_skew, &why) != 0) {
                if (cfg.verbose) {
                    char src[INET_ADDRSTRLEN];
                    fprintf(stderr, "[~] rejected HELLO from %s: %s\n",
                            fmt_ip(v.src_ip, src, sizeof(src)), why ? why : "?");
                }
                continue;
            }
            if (!is_plausible_unicast(msg.real_ip)) {
                if (cfg.verbose) fprintf(stderr, "[~] rejected non-unicast real_ip\n");
                continue;
            }
            if (!is_plausible_unicast(msg.probe_spoof_ip)) {
                if (cfg.verbose) fprintf(stderr, "[~] rejected bad probe_spoof_ip requested in HELLO\n");
                continue;
            }

            double now = mono_now();
            RateSlot *slot = rate_slot(rates, 256, msg.real_ip);
            if (slot->real_ip == msg.real_ip &&
                (now - slot->last) * 1000.0 < (double) cfg.min_interval_ms) {
                if (cfg.verbose) fprintf(stderr, "[~] rate-limited duplicate HELLO\n");
                continue;
            }
            slot->real_ip = msg.real_ip;
            slot->last = now;

            uint32_t out[MAX_SPOOF_IPS];
            int nout = 0;
            if (n_probe_spoof > 0) {
                for (int i = 0; i < n_probe_spoof; i++) out[nout++] = probe_list[i];
            } else {
                out[nout++] = msg.probe_spoof_ip;
            }

            if (cfg.verbose) {
                char rs[INET_ADDRSTRLEN], hs[INET_ADDRSTRLEN], ps[INET_ADDRSTRLEN];
                fprintf(stderr, "[*] accepted HELLO: real=%s hello_spoof=%s requested_probe_spoof=%s\n",
                        fmt_ip(msg.real_ip, rs, sizeof(rs)),
                        fmt_ip(msg.src_spoof_ip, hs, sizeof(hs)),
                        fmt_ip(msg.probe_spoof_ip, ps, sizeof(ps)));
            }

            for (int i = 0; i < nout; i++) {
                uint32_t spoof_ip = out[i];

                if (nseen < 1024 && !pair_seen(seen, nseen, msg.real_ip, spoof_ip)) {
                    seen[nseen].real_ip = msg.real_ip;
                    seen[nseen].spoof_ip = spoof_ip;
                    nseen++;
                    char rs[INET_ADDRSTRLEN], ss[INET_ADDRSTRLEN];
                    fmt_ip(msg.real_ip, rs, sizeof(rs));
                    fmt_ip(spoof_ip, ss, sizeof(ss));
                    printf("%s %s\n", rs, ss);
                    fflush(stdout);
                } else if (nseen >= 1024 && cfg.verbose) {
                    fprintf(stderr, "[!] seen-pair table full; not printing new pairs\n");
                }

                for (int k = 0; k < cfg.probe_count && running; k++) {
                    struct tg_msg probe;
                    tg_msg_build(&probe, TG_TYPE_PROBE, msg.real_ip,
                                 spoof_ip, spoof_ip,
                                 (uint64_t) time(NULL), rand_u64(), key, keylen);
                    int sent = send_spoof_udp(raw_fd, spoof_ip, msg.real_ip,
                                              (uint16_t) cfg.sport,
                                              (uint16_t) cfg.probe_port,
                                              &probe, sizeof(probe));
                    if (cfg.verbose) {
                        char rs[INET_ADDRSTRLEN], ss[INET_ADDRSTRLEN];
                        if (sent >= 0) {
                            fprintf(stderr, "[*] sent PROBE src %s:%d -> %s:%d (%d bytes)\n",
                                    fmt_ip(spoof_ip, ss, sizeof(ss)), cfg.sport,
                                    fmt_ip(msg.real_ip, rs, sizeof(rs)), cfg.probe_port, sent);
                        } else {
                            perror("send PROBE");
                        }
                    }
                    if (k + 1 < cfg.probe_count && cfg.probe_interval_ms > 0)
                        usleep((useconds_t) cfg.probe_interval_ms * 1000u);
                }
            }

            if (cfg.once) {
                close(cap_fd);
                close(raw_fd);
                return 0;
            }
        }
    }

    close(cap_fd);
    close(raw_fd);
    return 0;
}
