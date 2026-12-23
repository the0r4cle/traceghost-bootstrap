// common.h — raw IPv4 UDP/TCP-SYN/ICMP helpers and AF_PACKET capture parsing.
#ifndef TG_BOOT_COMMON_H
#define TG_BOOT_COMMON_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef PACKET_IGNORE_OUTGOING
#define PACKET_IGNORE_OUTGOING 23
#endif

// ── IPv4 / L4 header layouts (network-byte-order fields) ─────────────────────
struct iphdr_m {
    uint8_t  ihl_ver;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  proto;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
};

struct udphdr_m {
    uint16_t sport, dport, len, check;
};

struct tcphdr_m {
    uint16_t sport, dport;
    uint32_t seq, ack;
    uint8_t  off;          // data offset in high 4 bits
    uint8_t  flags;
    uint16_t window, check, urg;
};

struct icmphdr_m {
    uint8_t  type, code;
    uint16_t check, id, seq;
};

// Protocol selection mask (distinct from IP protocol numbers).
#define TG_P_UDP  1
#define TG_P_TCP  2
#define TG_P_ICMP 4
#define TG_P_ALL  (TG_P_UDP | TG_P_TCP | TG_P_ICMP)

// ── Internet checksum (RFC 1071) ─────────────────────────────────────────────
static inline uint16_t csum(const void *data, int len) {
    const uint16_t *p = (const uint16_t *) data;
    uint32_t sum = 0;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(const uint8_t *) p;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t) ~sum;
}

static inline uint32_t pseudo_sum(uint32_t saddr, uint32_t daddr,
                                  uint8_t proto, uint16_t l4len) {
    uint32_t s = 0;
    s += (saddr >> 16) & 0xffff;
    s += saddr & 0xffff;
    s += (daddr >> 16) & 0xffff;
    s += daddr & 0xffff;
    s += htons(proto);
    s += htons(l4len);
    return s;
}

static inline uint16_t l4_csum(uint32_t saddr, uint32_t daddr, uint8_t proto,
                               const void *l4, int l4len) {
    uint32_t sum = pseudo_sum(saddr, daddr, proto, (uint16_t) l4len);
    const uint16_t *p = (const uint16_t *) l4;
    int len = l4len;
    while (len > 1) { sum += *p++; len -= 2; }
    if (len) sum += *(const uint8_t *) p;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t) ~sum;
}

static inline void fill_ip(struct iphdr_m *ip, uint32_t saddr, uint32_t daddr,
                           uint8_t proto, uint16_t total_len, uint16_t id) {
    ip->ihl_ver  = (4 << 4) | 5;
    ip->tos      = 0;
    ip->tot_len  = htons(total_len);
    ip->id       = htons(id);
    ip->frag_off = htons(0x4000);    // Don't Fragment
    ip->ttl      = 64;
    ip->proto    = proto;
    ip->check    = 0;
    ip->saddr    = saddr;
    ip->daddr    = daddr;
    ip->check    = csum(ip, sizeof(*ip));
}

// ── Byte order helpers for packed protocol fields ────────────────────────────
static inline void store_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[7 - i] = (uint8_t) (v >> (8 * i));
}

static inline uint64_t load_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static inline uint64_t rand_u64(void) {
    uint64_t v = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, &v, sizeof(v));
        close(fd);
        if (n == (ssize_t) sizeof(v)) return v;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    v = ((uint64_t) ts.tv_sec << 32) ^ (uint64_t) ts.tv_nsec ^
        ((uint64_t) getpid() << 16);
    return v;
}

static inline double mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + (double) ts.tv_nsec / 1e9;
}

static inline int parse_ipv4(const char *s, uint32_t *out) {
    struct in_addr a;
    if (!s || inet_pton(AF_INET, s, &a) != 1) return -1;
    *out = a.s_addr;
    return 0;
}

static inline const char *fmt_ip(uint32_t addr, char *buf, size_t buflen) {
    if (!inet_ntop(AF_INET, &addr, buf, (socklen_t) buflen)) {
        if (buflen) buf[0] = '\0';
    }
    return buf;
}

// Parses "udp,tcp,icmp" / "all". Returns a TG_P_* mask or -1 on error.
static inline int parse_proto_mask(const char *s) {
    if (!s || !*s) return -1;
    char buf[128];
    strncpy(buf, s, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    int mask = 0;
    int any = 0;
    for (char *tok = strtok(buf, ",+ "); tok; tok = strtok(NULL, ",+ ")) {
        for (char *p = tok; *p; p++)
            if (*p >= 'A' && *p <= 'Z') *p = (char) (*p - 'A' + 'a');
        if      (!strcmp(tok, "udp"))  { mask |= TG_P_UDP;  any = 1; }
        else if (!strcmp(tok, "tcp"))  { mask |= TG_P_TCP;  any = 1; }
        else if (!strcmp(tok, "icmp")) { mask |= TG_P_ICMP; any = 1; }
        else if (!strcmp(tok, "all"))  { mask |= TG_P_ALL;  any = 1; }
        else return -1;
    }
    return any ? mask : -1;
}

static inline void proto_mask_str(int mask, char *out, size_t cap) {
    if (!cap) return;
    out[0] = 0;
    if (mask & TG_P_UDP)  strncat(out, "udp",  cap - strlen(out) - 1);
    if (mask & TG_P_TCP)  { if (out[0]) strncat(out, ",", cap - strlen(out) - 1);
                            strncat(out, "tcp", cap - strlen(out) - 1); }
    if (mask & TG_P_ICMP) { if (out[0]) strncat(out, ",", cap - strlen(out) - 1);
                            strncat(out, "icmp", cap - strlen(out) - 1); }
    if (!out[0]) snprintf(out, cap, "none");
}

static inline const char *ip_proto_name(uint8_t proto) {
    if (proto == 17) return "udp";
    if (proto == 6)  return "tcp";
    if (proto == 1)  return "icmp";
    return "?";
}

// Best-effort source address the kernel would use to reach `dst`.
static inline int route_source_ip(uint32_t dst, int port, char *out, size_t outlen) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = dst;
    sin.sin_port = htons((uint16_t) port);
    if (connect(s, (struct sockaddr *) &sin, sizeof(sin)) != 0) {
        close(s);
        return -1;
    }
    struct sockaddr_in own;
    socklen_t ownlen = sizeof(own);
    if (getsockname(s, (struct sockaddr *) &own, &ownlen) != 0) {
        close(s);
        return -1;
    }
    close(s);
    if (!inet_ntop(AF_INET, &own.sin_addr, out, outlen)) return -1;
    return 0;
}

// ── Raw packet send ──────────────────────────────────────────────────────────
static inline int open_raw_send(void) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) return -1;
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }
    int sndbuf = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    return fd;
}

// Builds IPv4 + UDP into `buf` and returns total packet length, or -1.
static inline int build_udp_packet(uint8_t *buf, size_t cap,
                                   uint32_t saddr, uint32_t daddr,
                                   uint16_t sport, uint16_t dport,
                                   const void *payload, size_t plen) {
    size_t total = sizeof(struct iphdr_m) + sizeof(struct udphdr_m) + plen;
    if (total > cap || total > 65535) return -1;
    if (plen > 65535 - sizeof(struct udphdr_m)) return -1;

    struct iphdr_m  *ip  = (struct iphdr_m *) buf;
    struct udphdr_m *udp = (struct udphdr_m *) (buf + sizeof(*ip));
    uint8_t         *data = buf + sizeof(*ip) + sizeof(*udp);
    if (plen) memcpy(data, payload, plen);

    int l4len = (int) (sizeof(*udp) + plen);
    udp->sport = htons(sport);
    udp->dport = htons(dport);
    udp->len   = htons((uint16_t) l4len);
    udp->check = 0;
    uint16_t uc = l4_csum(saddr, daddr, 17, udp, l4len);
    if (uc == 0) uc = 0xffff;
    udp->check = uc;

    fill_ip(ip, saddr, daddr, 17, (uint16_t) total,
            (uint16_t) (rand_u64() & 0xffff));
    return (int) total;
}

static inline int build_tcp_syn_packet(uint8_t *buf, size_t cap,
                                       uint32_t saddr, uint32_t daddr,
                                       uint16_t sport, uint16_t dport,
                                       const void *payload, size_t plen) {
    size_t total = sizeof(struct iphdr_m) + sizeof(struct tcphdr_m) + plen;
    if (total > cap || total > 65535) return -1;

    struct iphdr_m  *ip  = (struct iphdr_m *) buf;
    struct tcphdr_m *tcp = (struct tcphdr_m *) (buf + sizeof(*ip));
    uint8_t         *data = buf + sizeof(*ip) + sizeof(*tcp);
    memset(tcp, 0, sizeof(*tcp));
    if (plen) memcpy(data, payload, plen);

    tcp->sport  = htons(sport);
    tcp->dport  = htons(dport);
    tcp->seq    = htonl((uint32_t) rand_u64());
    tcp->ack    = 0;
    tcp->off    = (5 << 4);       // 20-byte TCP header, payload follows
    tcp->flags  = 0x02;           // SYN (with authenticated payload)
    tcp->window = htons(8192);
    tcp->urg    = 0;
    tcp->check  = 0;
    int l4len = (int) (sizeof(*tcp) + plen);
    tcp->check  = l4_csum(saddr, daddr, 6, tcp, l4len);

    fill_ip(ip, saddr, daddr, 6, (uint16_t) total,
            (uint16_t) (rand_u64() & 0xffff));
    return (int) total;
}

static inline int build_icmp_echo_packet(uint8_t *buf, size_t cap,
                                         uint32_t saddr, uint32_t daddr,
                                         uint16_t icmp_id,
                                         const void *payload, size_t plen) {
    size_t total = sizeof(struct iphdr_m) + sizeof(struct icmphdr_m) + plen;
    if (total > cap || total > 65535) return -1;

    struct iphdr_m   *ip   = (struct iphdr_m *) buf;
    struct icmphdr_m *icmp = (struct icmphdr_m *) (buf + sizeof(*ip));
    uint8_t          *data = buf + sizeof(*ip) + sizeof(*icmp);
    icmp->type  = 8;              // echo request
    icmp->code  = 0;
    icmp->id    = htons(icmp_id);
    icmp->seq   = htons(1);
    icmp->check = 0;
    if (plen) memcpy(data, payload, plen);
    int l4len = (int) (sizeof(*icmp) + plen);
    icmp->check = csum(icmp, l4len);

    fill_ip(ip, saddr, daddr, 1, (uint16_t) total,
            (uint16_t) (rand_u64() & 0xffff));
    return (int) total;
}

// proto is one of TG_P_UDP / TG_P_TCP / TG_P_ICMP.
static inline int build_packet(uint8_t *buf, size_t cap, int proto,
                               uint32_t saddr, uint32_t daddr,
                               uint16_t sport, uint16_t dport,
                               uint16_t icmp_id,
                               const void *payload, size_t plen) {
    if (proto == TG_P_UDP)
        return build_udp_packet(buf, cap, saddr, daddr, sport, dport, payload, plen);
    if (proto == TG_P_TCP)
        return build_tcp_syn_packet(buf, cap, saddr, daddr, sport, dport, payload, plen);
    if (proto == TG_P_ICMP)
        return build_icmp_echo_packet(buf, cap, saddr, daddr, icmp_id, payload, plen);
    return -1;
}

static inline int send_spoof_packet(int raw_fd, int proto,
                                    uint32_t saddr, uint32_t daddr,
                                    uint16_t sport, uint16_t dport,
                                    uint16_t icmp_id,
                                    const void *payload, size_t plen) {
    uint8_t pkt[1500];
    int n = build_packet(pkt, sizeof(pkt), proto, saddr, daddr, sport, dport,
                         icmp_id, payload, plen);
    if (n < 0) return -1;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = daddr;
    return (int) sendto(raw_fd, pkt, (size_t) n, 0,
                        (struct sockaddr *) &dst, sizeof(dst));
}

// ── AF_PACKET capture ────────────────────────────────────────────────────────
static inline int open_capture(const char *iface, long rcvbuf) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) return -1;
    if (rcvbuf > 0) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    int one = 1;
    setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof(one));
    if (iface && iface[0]) {
        if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface,
                       (socklen_t) strlen(iface)) != 0) {
            close(fd);
            return -1;
        }
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

struct pkt_view {
    uint8_t  ip_proto;      // 6 TCP, 17 UDP, 1 ICMP
    uint32_t src_ip;        // network order
    uint32_t dst_ip;        // network order
    uint16_t sport;         // host order (0 for ICMP)
    uint16_t dport;         // host order (0 for ICMP)
    uint8_t  tcp_flags;     // valid when ip_proto == 6
    uint8_t  icmp_type;     // valid when ip_proto == 1
    uint16_t icmp_id;       // host order, valid when ip_proto == 1
    const uint8_t *payload;
    size_t payload_len;
};

// ── Candidate IP / CIDR lists ────────────────────────────────────────────────
#define TG_MAX_TARGETS 262144

typedef struct {
    uint32_t *ips;
    size_t n;
    size_t cap;
} IpList;

static inline void ip_list_free(IpList *l) {
    free(l->ips);
    l->ips = NULL;
    l->n = l->cap = 0;
}

static inline int ip_list_reserve(IpList *l, size_t want) {
    if (want <= l->cap) return 0;
    size_t cap = l->cap ? l->cap : 256;
    while (cap < want) cap *= 2;
    uint32_t *p = (uint32_t *) realloc(l->ips, cap * sizeof(uint32_t));
    if (!p) return -1;
    l->ips = p;
    l->cap = cap;
    return 0;
}

// Adds a single IPv4 or a CIDR ("1.2.3.4" or "1.2.3.0/24").
// Returns 0 on success, -1 bad syntax, -2 too many targets, -3 OOM.
static inline int ip_list_add_spec(IpList *l, const char *spec) {
    char buf[128];
    strncpy(buf, spec, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;

    int prefix = 32;
    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = 0;
        char *end = NULL;
        long p = strtol(slash + 1, &end, 10);
        if (!end || *end != '\0' || p < 0 || p > 32) return -1;
        prefix = (int) p;
    }

    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1) return -1;
    uint32_t host  = ntohl(a.s_addr);
    uint32_t mask  = prefix == 0 ? 0u : (0xffffffffu << (32 - prefix));
    uint32_t base  = host & mask;
    uint64_t count;
    uint32_t start;
    if (prefix >= 31) {
        count = 1ULL << (32 - prefix);
        start = base;
    } else {
        count = (1ULL << (32 - prefix)) - 2;   // skip network + broadcast
        start = base + 1;
    }
    if (count == 0) return -1;
    if (count > TG_MAX_TARGETS || l->n + count > TG_MAX_TARGETS) return -2;
    if (ip_list_reserve(l, l->n + (size_t) count) != 0) return -3;
    for (uint64_t i = 0; i < count; i++)
        l->ips[l->n++] = htonl(start + (uint32_t) i);
    return 0;
}

static inline int cmp_u32_asc(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *) a, y = *(const uint32_t *) b;
    return (x > y) - (x < y);
}

static inline void ip_list_sort_unique(IpList *l) {
    if (l->n < 2) return;
    qsort(l->ips, l->n, sizeof(uint32_t), cmp_u32_asc);
    size_t w = 1;
    for (size_t i = 1; i < l->n; i++) {
        if (l->ips[i] != l->ips[w - 1]) l->ips[w++] = l->ips[i];
    }
    l->n = w;
}

static inline void sleep_seconds(double s) {
    if (s <= 0) return;
    struct timespec ts;
    ts.tv_sec  = (time_t) s;
    ts.tv_nsec = (long) ((s - (double) ts.tv_sec) * 1e9);
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

// ── Small open-addressed set for deduplicating printed pairs ─────────────────
#define TG_SEEN_CAP 131072

typedef struct {
    uint32_t a;     // real IP (network order); 0 = empty slot
    uint32_t b;     // spoof IP (network order)
} TgSeenPair;

static inline int tg_seen_add(TgSeenPair *set, size_t cap, uint32_t a, uint32_t b) {
    if (a == 0) a = 1;      // never used as a real address; keeps 0 = empty
    uint32_t h = (a * 2654435761u) ^ (b * 0x9e3779b1u);
    size_t i = (size_t) h & (cap - 1);
    for (size_t n = 0; n < cap; n++) {
        if (set[i].a == 0) {
            set[i].a = a;
            set[i].b = b;
            return 1;
        }
        if (set[i].a == a && set[i].b == b) return 0;
        i = (i + 1) & (cap - 1);
    }
    return 0;
}

// Parses an Ethernet frame (with optional 802.1Q/802.1ad tags) containing
// IPv4 + UDP, TCP, or ICMP. Returns 0 and fills `v` when supported.
static inline int parse_frame_packet(const uint8_t *buf, size_t len,
                                     struct pkt_view *v) {
    memset(v, 0, sizeof(*v));
    if (len < 14) return -1;
    size_t off = 12;
    uint16_t ethertype = (uint16_t) ((buf[off] << 8) | buf[off + 1]);
    off += 2;
    int tags = 0;
    while ((ethertype == 0x8100 || ethertype == 0x88a8) && tags < 3) {
        if (len < off + 4) return -1;
        ethertype = (uint16_t) ((buf[off + 2] << 8) | buf[off + 3]);
        off += 4;
        tags++;
    }
    if (ethertype != 0x0800) return -1;
    if (len < off + 20) return -1;

    const uint8_t *ip = buf + off;
    if ((ip[0] >> 4) != 4) return -1;
    size_t ihl = (size_t) (ip[0] & 0x0f) * 4;
    if (ihl < 20 || len < off + ihl) return -1;

    uint8_t ip_proto = ip[9];
    uint16_t tot_len = (uint16_t) ((ip[2] << 8) | ip[3]);
    if (tot_len < ihl) return -1;
    size_t captured_ip = len - off;
    if (captured_ip > tot_len) captured_ip = tot_len;
    size_t l4len = captured_ip - ihl;
    const uint8_t *l4 = ip + ihl;

    v->ip_proto = ip_proto;
    memcpy(&v->src_ip, ip + 12, 4);
    memcpy(&v->dst_ip, ip + 16, 4);

    if (ip_proto == 17) {                       // UDP
        if (l4len < 8) return -1;
        uint16_t ulen = (uint16_t) ((l4[4] << 8) | l4[5]);
        if (ulen < 8 || (size_t) ulen > l4len) return -1;
        v->sport = (uint16_t) ((l4[0] << 8) | l4[1]);
        v->dport = (uint16_t) ((l4[2] << 8) | l4[3]);
        v->payload = l4 + 8;
        v->payload_len = (size_t) ulen - 8;
        return 0;
    }
    if (ip_proto == 6) {                        // TCP
        if (l4len < 20) return -1;
        size_t hlen = (size_t) (l4[12] >> 4) * 4;
        if (hlen < 20 || hlen > l4len) return -1;
        v->sport = (uint16_t) ((l4[0] << 8) | l4[1]);
        v->dport = (uint16_t) ((l4[2] << 8) | l4[3]);
        v->tcp_flags = l4[13];
        v->payload = l4 + hlen;
        v->payload_len = l4len - hlen;
        return 0;
    }
    if (ip_proto == 1) {                        // ICMP
        if (l4len < 8) return -1;
        v->icmp_type = l4[0];
        v->icmp_id = (uint16_t) ((l4[4] << 8) | l4[5]);
        v->payload = l4 + 8;
        v->payload_len = l4len - 8;
        return 0;
    }
    return -1;
}

#endif
