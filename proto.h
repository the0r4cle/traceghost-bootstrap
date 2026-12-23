// proto.h — authenticated bootstrap message format (asymmetric spoof IPs).
//
// Wire format (all multi-byte integers network byte order), 72 bytes:
//   magic[8] "TGBOOT02" | type u8 | version u8 | reserved[2] |
//   real_ip u32 | src_spoof_ip u32 | probe_spoof_ip u32 |
//   timestamp u64 | nonce u64 | hmac[32]
//
// Fields:
//   real_ip         Iran node's real address (broker sends PROBE here).
//   src_spoof_ip    Source IP actually on the wire for THIS packet.
//                   HELLO: egress spoof (e.g. Arvan CDN IP).
//                   PROBE: ingress spoof (e.g. GitHub IP).
//   probe_spoof_ip  Source IP the broker must use for the PROBE.
//                   HELLO: requested by the beacon (e.g. GitHub IP).
//                   PROBE: equal to src_spoof_ip.
//
// hmac is HMAC-SHA256 over the first 40 bytes (everything before hmac).
#ifndef TG_BOOT_PROTO_H
#define TG_BOOT_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#include "common.h"
#include "crypto.h"

#define TG_TYPE_HELLO 1
#define TG_TYPE_PROBE 2
#define TG_VERSION    2
#define TG_MAGIC_LEN  8
#define TG_MAC_LEN    32

struct __attribute__((packed)) tg_msg {
    uint8_t  magic[TG_MAGIC_LEN];
    uint8_t  type;
    uint8_t  version;
    uint8_t  reserved[2];
    uint32_t real_ip;         // network order
    uint32_t src_spoof_ip;    // network order: source IP on this packet
    uint32_t probe_spoof_ip;  // network order: source IP for the PROBE leg
    uint8_t  timestamp[8];    // big-endian unix seconds
    uint8_t  nonce[8];        // big-endian random value
    uint8_t  mac[TG_MAC_LEN];
};

#define TG_HMAC_INPUT_LEN ((size_t) offsetof(struct tg_msg, mac))

static const uint8_t TG_MAGIC[TG_MAGIC_LEN] = {
    'T', 'G', 'B', 'O', 'O', 'T', '0', '2'
};

static inline void tg_msg_build(struct tg_msg *m, uint8_t type,
                                uint32_t real_ip,
                                uint32_t src_spoof_ip,
                                uint32_t probe_spoof_ip,
                                uint64_t timestamp, uint64_t nonce,
                                const uint8_t *key, size_t keylen) {
    memset(m, 0, sizeof(*m));
    memcpy(m->magic, TG_MAGIC, TG_MAGIC_LEN);
    m->type = type;
    m->version = TG_VERSION;
    m->real_ip = real_ip;
    m->src_spoof_ip = src_spoof_ip;
    m->probe_spoof_ip = probe_spoof_ip;
    store_be64(m->timestamp, timestamp);
    store_be64(m->nonce, nonce);
    hmac_sha256(key, keylen, (const uint8_t *) m, TG_HMAC_INPUT_LEN, m->mac);
}

// Returns 0 if valid. `wire_src` is the IP source observed on the wire
// (network order). `expect_real_ip` may be 0 to accept any value.
// `expect_probe_spoof` may be 0 to accept any requested/used PROBE spoof.
static inline int tg_msg_verify(const struct tg_msg *m,
                                const uint8_t *key, size_t keylen,
                                uint8_t expect_type,
                                uint32_t expect_real_ip,
                                uint32_t expect_probe_spoof,
                                uint32_t wire_src,
                                time_t now, long max_skew,
                                const char **why) {
    if (memcmp(m->magic, TG_MAGIC, TG_MAGIC_LEN) != 0) {
        if (why) *why = "bad magic";
        return -1;
    }
    if (m->type != expect_type) {
        if (why) *why = "wrong message type";
        return -1;
    }
    if (m->version != TG_VERSION) {
        if (why) *why = "unsupported version";
        return -1;
    }
    if (m->reserved[0] || m->reserved[1]) {
        if (why) *why = "reserved bytes not zero";
        return -1;
    }
    if (m->src_spoof_ip != wire_src) {
        if (why) *why = "wire source does not match src_spoof_ip field";
        return -1;
    }
    if (expect_real_ip && m->real_ip != expect_real_ip) {
        if (why) *why = "real_ip does not match this host";
        return -1;
    }
    if (expect_probe_spoof && m->probe_spoof_ip != expect_probe_spoof) {
        if (why) *why = "probe_spoof_ip is not the expected source";
        return -1;
    }
    if (m->real_ip == 0 || m->src_spoof_ip == 0 || m->probe_spoof_ip == 0) {
        if (why) *why = "zero address in message";
        return -1;
    }
    // A PROBE must actually be sourced from the address it advertises.
    if (m->type == TG_TYPE_PROBE && m->src_spoof_ip != m->probe_spoof_ip) {
        if (why) *why = "PROBE src_spoof_ip and probe_spoof_ip differ";
        return -1;
    }

    uint8_t mac[TG_MAC_LEN];
    hmac_sha256(key, keylen, (const uint8_t *) m, TG_HMAC_INPUT_LEN, mac);
    if (!ct_equal(mac, m->mac, TG_MAC_LEN)) {
        if (why) *why = "bad HMAC";
        return -1;
    }

    uint64_t ts = load_be64(m->timestamp);
    int64_t diff = (int64_t) ts - (int64_t) now;
    if (diff < 0) diff = -diff;
    if (max_skew > 0 && diff > (int64_t) max_skew) {
        if (why) *why = "timestamp outside allowed skew";
        return -1;
    }
    return 0;
}

static inline int is_plausible_unicast(uint32_t addr_net) {
    uint32_t h = ntohl(addr_net);
    if (h == 0 || h == 0xffffffffu) return 0;
    if ((h >> 24) == 0) return 0;            // 0.0.0.0/8
    if ((h >> 28) == 0xe) return 0;          // multicast 224/4
    if (h == 0x7f000001u) return 1;          // allow loopback for tests
    if ((h >> 24) == 0x7f) return 0;
    return 1;
}

#endif
