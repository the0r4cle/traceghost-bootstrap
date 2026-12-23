// tg-beacon.c — Iran-side bootstrap initiator.
//
// Sends authenticated HELLO packets whose source is the egress spoof
// (hello_spoof_ip, e.g. an Arvan CDN address allowed to reach the broker),
// and asks the broker to return PROBE packets from probe_spoof_ip (e.g. a
// GitHub address allowed into Iran). On a verified PROBE it prints exactly:
//
//     <real-ip> <inbound-spoofed-ip>
//
// and exits 0 by default. Use --stay to keep listening.
//
// Build:  make
// Run:    sudo ./tg-beacon --broker 198.51.100.10 --real-ip 203.0.113.20
//             --hello-spoof-ip <arvan-cdn-ip> --probe-spoof-ip 140.82.112.3
//             --key-file psk.hex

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
        "Usage: tg-beacon [options]\n"
        "\n"
        "Iran-side bootstrap node. Sends HMAC-authenticated HELLO packets with\n"
        "hello_spoof_ip as source, asking the broker to send PROBE packets with\n"
        "probe_spoof_ip as source. On success prints: REAL_IP SPOOFED_IP\n"
        "\n"
        "Options:\n"
        "  -c, --config <file>       INI config (default: tg-beacon.conf)\n"
        "  -b, --broker <ip>         broker IPv4 address (required)\n"
        "  -r, --real-ip <ip>        this host's real IPv4 (default: route lookup)\n"
        "  -s, --hello-spoof-ip <ip> source IP for outgoing HELLO; e.g. Arvan CDN\n"
        "                            address allowed to reach the broker (required)\n"
        "      --probe-spoof-ip <ip> source IP broker must use for PROBE; e.g.\n"
        "                            GitHub address allowed into Iran (required)\n"
        "  -i, --iface <name>        capture interface (default: all interfaces)\n"
        "  -k, --key-file <file>     shared HMAC key file (default: psk.hex)\n"
        "      --hello-port <p>      broker HELLO UDP port        (default: 44444)\n"
        "      --probe-port <p>      local PROBE UDP port          (default: 44445)\n"
        "      --sport <p>           spoofed UDP source port      (default: 443)\n"
        "      --interval <secs>     HELLO resend interval         (default: 2.0)\n"
        "      --timeout <secs>      give up after this long; 0=never (default: 60)\n"
        "      --max-skew <secs>     allowed timestamp skew        (default: 300)\n"
        "      --stay                keep running after first match\n"
        "  -v, --verbose             diagnostics on stderr\n"
        "  -h, --help                show this help\n"
        "\n"
        "Output is one line per verified pair, nothing else on stdout:\n"
        "  203.0.113.20 140.82.112.3\n"
    );
}

static int parse_cli(int argc, char **argv, BeaconCfg *cfg) {
    static struct option opts[] = {
        { "config",         required_argument, 0, 'c' },
        { "broker",         required_argument, 0, 'b' },
        { "real-ip",        required_argument, 0, 'r' },
        { "hello-spoof-ip", required_argument, 0, 's' },
        { "probe-spoof-ip", required_argument, 0, 1008 },
        { "iface",          required_argument, 0, 'i' },
        { "key-file",       required_argument, 0, 'k' },
        { "hello-port",     required_argument, 0, 1001 },
        { "probe-port",     required_argument, 0, 1002 },
        { "sport",          required_argument, 0, 1003 },
        { "interval",       required_argument, 0, 1004 },
        { "timeout",        required_argument, 0, 1005 },
        { "max-skew",       required_argument, 0, 1006 },
        { "stay",           no_argument,       0, 1007 },
        { "verbose",        no_argument,       0, 'v' },
        { "help",           no_argument,       0, 'h' },
        { 0, 0, 0, 0 },
    };

    const char *cfg_path = "tg-beacon.conf";
    int explicit_cfg = 0;

    optind = 1;
    int ch;
    while ((ch = getopt_long(argc, argv, "b:r:s:i:k:c:vh", opts, NULL)) != -1) {
        if (ch == 'c') { cfg_path = optarg; explicit_cfg = 1; }
        else if (ch == 'h') { print_usage(stdout); exit(0); }
    }
    load_beacon_cfg(cfg_path, explicit_cfg, cfg);

    optind = 1;
    while ((ch = getopt_long(argc, argv, "b:r:s:i:k:c:vh", opts, NULL)) != -1) {
        switch (ch) {
            case 'c': case 'h': break;
            case 'v': cfg->verbose = 1; break;
            case 'b': cfg_copy(cfg->broker_ip, sizeof(cfg->broker_ip), optarg); break;
            case 'r': cfg_copy(cfg->real_ip, sizeof(cfg->real_ip), optarg); break;
            case 's': cfg_copy(cfg->hello_spoof_ip, sizeof(cfg->hello_spoof_ip), optarg); break;
            case 'i': cfg_copy(cfg->iface, sizeof(cfg->iface), optarg); break;
            case 'k': cfg_copy(cfg->key_file, sizeof(cfg->key_file), optarg); break;
            case 1001: cfg->hello_port = atoi(optarg); break;
            case 1002: cfg->probe_port = atoi(optarg); break;
            case 1003: cfg->sport = atoi(optarg); break;
            case 1004: cfg->interval = atof(optarg); break;
            case 1005: cfg->timeout = atof(optarg); break;
            case 1006: cfg->max_skew = atol(optarg); break;
            case 1007: cfg->stay = 1; break;
            case 1008: cfg_copy(cfg->probe_spoof_ip, sizeof(cfg->probe_spoof_ip), optarg); break;
            default: return -1;
        }
    }
    return 0;
}

static int valid_port(int p) { return p > 0 && p <= 65535; }

static int seen_spoof(const uint32_t *seen, int n, uint32_t ip) {
    for (int i = 0; i < n; i++) if (seen[i] == ip) return 1;
    return 0;
}

int main(int argc, char **argv) {
    BeaconCfg cfg;
    beacon_defaults(&cfg);
    if (parse_cli(argc, argv, &cfg) < 0) { print_usage(stderr); return 1; }

    if (!cfg.broker_ip[0])     { fprintf(stderr, "[!] broker_ip / --broker is required\n"); return 1; }
    if (!cfg.hello_spoof_ip[0]) {
        fprintf(stderr, "[!] hello_spoof_ip / --hello-spoof-ip is required (e.g. Arvan CDN IP)\n");
        return 1;
    }
    if (!cfg.probe_spoof_ip[0]) {
        fprintf(stderr, "[!] probe_spoof_ip / --probe-spoof-ip is required (e.g. GitHub IP)\n");
        return 1;
    }

    uint32_t broker_ip, hello_spoof, probe_spoof, real_ip;
    if (parse_ipv4(cfg.broker_ip, &broker_ip) < 0) {
        fprintf(stderr, "[!] bad broker IPv4: %s\n", cfg.broker_ip); return 1;
    }
    if (parse_ipv4(cfg.hello_spoof_ip, &hello_spoof) < 0 || hello_spoof == 0) {
        fprintf(stderr, "[!] bad hello spoof IPv4: %s\n", cfg.hello_spoof_ip); return 1;
    }
    if (parse_ipv4(cfg.probe_spoof_ip, &probe_spoof) < 0 || probe_spoof == 0) {
        fprintf(stderr, "[!] bad probe spoof IPv4: %s\n", cfg.probe_spoof_ip); return 1;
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
    if (cfg.interval <= 0) { fprintf(stderr, "[!] interval must be > 0\n"); return 1; }
    if (cfg.timeout < 0) { fprintf(stderr, "[!] timeout must be >= 0\n"); return 1; }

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
        char rs[INET_ADDRSTRLEN], bs[INET_ADDRSTRLEN];
        char hs[INET_ADDRSTRLEN], ps[INET_ADDRSTRLEN];
        fprintf(stderr, "[*] tg-beacon starting\n");
        fprintf(stderr, "[*] real %s  hello_spoof %s  probe_spoof %s  broker %s\n",
                fmt_ip(real_ip, rs, sizeof(rs)),
                fmt_ip(hello_spoof, hs, sizeof(hs)),
                fmt_ip(probe_spoof, ps, sizeof(ps)),
                fmt_ip(broker_ip, bs, sizeof(bs)));
        fprintf(stderr, "[*] HELLO src %s -> %s:%d  listen for PROBE src %s -> udp/%d  iface=%s\n",
                fmt_ip(hello_spoof, hs, sizeof(hs)), cfg.broker_ip, cfg.hello_port,
                fmt_ip(probe_spoof, ps, sizeof(ps)), cfg.probe_port,
                cfg.iface[0] ? cfg.iface : "any");
    }

    double start = mono_now();
    double deadline = cfg.timeout > 0 ? start + cfg.timeout : 0.0;
    double next_hello = 0.0;
    int got = 0;
    uint32_t seen[64];
    int nseen = 0;

    while (running) {
        double now = mono_now();

        if (now >= next_hello) {
            struct tg_msg msg;
            tg_msg_build(&msg, TG_TYPE_HELLO, real_ip, hello_spoof, probe_spoof,
                         (uint64_t) time(NULL), rand_u64(), key, keylen);
            int sent = send_spoof_udp(raw_fd, hello_spoof, broker_ip,
                                      (uint16_t) cfg.sport,
                                      (uint16_t) cfg.hello_port,
                                      &msg, sizeof(msg));
            if (cfg.verbose && sent >= 0) {
                char hs[INET_ADDRSTRLEN], rs[INET_ADDRSTRLEN], ps[INET_ADDRSTRLEN];
                fprintf(stderr, "[*] sent HELLO src %s:%d -> %s:%d "
                                "(real %s, request PROBE src %s) (%d bytes)\n",
                        fmt_ip(hello_spoof, hs, sizeof(hs)), cfg.sport,
                        fmt_ip(broker_ip, rs, sizeof(rs)), cfg.hello_port,
                        cfg.real_ip,
                        fmt_ip(probe_spoof, ps, sizeof(ps)), sent);
            } else if (sent < 0 && cfg.verbose) {
                perror("send HELLO");
            }
            next_hello = now + cfg.interval;
        }

        if (!got && deadline > 0 && now >= deadline) break;

        struct pollfd pfd;
        pfd.fd = cap_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 50);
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
            if (v.dport != cfg.probe_port) continue;
            if (v.payload_len != sizeof(struct tg_msg)) continue;

            struct tg_msg msg;
            memcpy(&msg, v.payload, sizeof(msg));
            const char *why = NULL;
            if (tg_msg_verify(&msg, key, keylen, TG_TYPE_PROBE, real_ip,
                              probe_spoof, v.src_ip, time(NULL), cfg.max_skew,
                              &why) != 0) {
                if (cfg.verbose) {
                    char src[INET_ADDRSTRLEN];
                    fprintf(stderr, "[~] rejected packet from %s: %s\n",
                            fmt_ip(v.src_ip, src, sizeof(src)), why ? why : "?");
                }
                continue;
            }

            char rs[INET_ADDRSTRLEN], ss[INET_ADDRSTRLEN];
            fmt_ip(real_ip, rs, sizeof(rs));
            fmt_ip(msg.src_spoof_ip, ss, sizeof(ss));

            if (cfg.stay) {
                if (!seen_spoof(seen, nseen, msg.src_spoof_ip) && nseen < 64) {
                    seen[nseen++] = msg.src_spoof_ip;
                    printf("%s %s\n", rs, ss);
                    fflush(stdout);
                }
                got = 1;
                deadline = 0.0;
            } else {
                printf("%s %s\n", rs, ss);
                fflush(stdout);
                close(cap_fd);
                close(raw_fd);
                return 0;
            }
        }
    }

    close(cap_fd);
    close(raw_fd);
    if (!got) {
        fprintf(stderr, "[!] timed out waiting for PROBE\n");
        return 1;
    }
    return 0;
}
