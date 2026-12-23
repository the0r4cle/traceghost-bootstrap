#include <stdio.h>
#include <string.h>

#include "proto.h"

static int failures = 0;

static void check(int cond, const char *name) {
    printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) failures++;
}

static void to_hex(const uint8_t *b, size_t n, char *out) {
    static const char *h = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = h[b[i] >> 4];
        out[i * 2 + 1] = h[b[i] & 15];
    }
    out[n * 2] = 0;
}

static int wrap_eth(const uint8_t *ip, int iplen, uint8_t *frame, size_t cap) {
    if ((size_t) iplen + 14 > cap) return -1;
    memset(frame, 0, 14);
    frame[12] = 0x08;
    frame[13] = 0x00;
    memcpy(frame + 14, ip, (size_t) iplen);
    return iplen + 14;
}

int main(void) {
    uint8_t d[32];
    char hex[65];

    sha256_bytes("", 0, d);
    to_hex(d, 32, hex);
    check(!strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb924"
                       "27ae41e4649b934ca495991b7852b855"),
          "SHA-256 empty string");

    sha256_bytes("abc", 3, d);
    to_hex(d, 32, hex);
    check(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223"
                       "b00361a396177a9cb410ff61f20015ad"),
          "SHA-256 abc");

    const uint8_t *hkey = (const uint8_t *) "key";
    const uint8_t *hmsg = (const uint8_t *) "The quick brown fox jumps over the lazy dog";
    hmac_sha256(hkey, 3, hmsg, strlen((const char *) hmsg), d);
    to_hex(d, 32, hex);
    check(!strcmp(hex, "f7bc83f430538424b13298e6aa6fb143"
                       "ef4d59a14946175997479dbc2d1a3cd8"),
          "HMAC-SHA256 RFC 4231-style vector");

    const uint8_t key[] = "0123456789abcdef0123456789abcdef";
    uint32_t real_ip = inet_addr("203.0.113.20");
    uint32_t broker_ip = inet_addr("198.51.100.10");
    uint32_t hello_spoof = inet_addr("198.51.100.77");    // egress candidate
    uint32_t probe_spoof = inet_addr("140.82.112.3");     // ingress candidate

    struct tg_msg m;
    tg_msg_build(&m, TG_TYPE_HELLO, real_ip, hello_spoof,
                 1700000000ULL, 42, key, sizeof(key) - 1);
    check(sizeof(struct tg_msg) == 68, "message size is 68 bytes");

    const char *why = NULL;
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0,
                        hello_spoof, 1700000000, 60, &why) == 0,
          "valid HELLO accepted by content");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_PROBE, 0,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "wrong type rejected");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, real_ip + 1,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "wrong real_ip rejected");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0,
                        probe_spoof, 1700000000, 60, &why) != 0,
          "wire source mismatch rejected");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0,
                        hello_spoof, 1700000300, 60, &why) != 0,
          "expired timestamp rejected");

    uint8_t wrong_key[32];
    memset(wrong_key, 0x41, sizeof(wrong_key));
    check(tg_msg_verify(&m, wrong_key, sizeof(wrong_key), TG_TYPE_HELLO, 0,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "wrong key rejected");

    struct tg_msg tampered = m;
    tampered.mac[0] ^= 1;
    check(tg_msg_verify(&tampered, key, sizeof(key) - 1, TG_TYPE_HELLO, 0,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "tampered HMAC rejected");

    // PROBE leg: any source is accepted on content, so this must validate
    // without any preconfigured expected spoof IP.
    struct tg_msg p;
    tg_msg_build(&p, TG_TYPE_PROBE, real_ip, probe_spoof,
                 1700000000ULL, 43, key, sizeof(key) - 1);
    check(tg_msg_verify(&p, key, sizeof(key) - 1, TG_TYPE_PROBE, real_ip,
                        probe_spoof, 1700000000, 60, &why) == 0,
          "valid PROBE accepted by content");
    check(tg_msg_verify(&p, key, sizeof(key) - 1, TG_TYPE_PROBE, real_ip,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "PROBE wire source mismatch rejected");
    check(tg_msg_verify(&p, key, sizeof(key) - 1, TG_TYPE_PROBE, real_ip + 1,
                        probe_spoof, 1700000000, 60, &why) != 0,
          "PROBE wrong real_ip rejected");

    // A different source IP is equally acceptable when the content is valid.
    struct tg_msg p2;
    uint32_t other_probe_spoof = inet_addr("140.82.113.9");
    tg_msg_build(&p2, TG_TYPE_PROBE, real_ip, other_probe_spoof,
                 1700000000ULL, 44, key, sizeof(key) - 1);
    check(tg_msg_verify(&p2, key, sizeof(key) - 1, TG_TYPE_PROBE, real_ip,
                        other_probe_spoof, 1700000000, 60, &why) == 0,
          "PROBE from another valid source accepted (no source pinning)");

    // Protocol selection parsing.
    check(parse_proto_mask("udp") == TG_P_UDP, "proto parser: udp");
    check(parse_proto_mask("udp,tcp,icmp") == TG_P_ALL, "proto parser: all three");
    check(parse_proto_mask("all") == TG_P_ALL, "proto parser: all keyword");
    check(parse_proto_mask("TCP, ICMP") == (TG_P_TCP | TG_P_ICMP),
          "proto parser: uppercase/spaces");
    check(parse_proto_mask("bogus") == -1, "proto parser: rejects unknown");

    // Packet builders + capture parser round-trip for UDP, TCP SYN, ICMP.
    uint32_t src = hello_spoof, dst = broker_ip;
    uint8_t ipbuf[256], frame[512];
    struct pkt_view v;

    int n = build_packet(ipbuf, sizeof(ipbuf), TG_P_UDP, src, dst,
                         443, 44444, 0x5447, &m, sizeof(m));
    check(n == 20 + 8 + 68, "UDP packet length");
    check(csum(ipbuf, 20) == 0, "UDP IP checksum valid");
    check(l4_csum(src, dst, 17, ipbuf + 20, n - 20) == 0, "UDP checksum valid");
    int flen = wrap_eth(ipbuf, n, frame, sizeof(frame));
    check(parse_frame_packet(frame, (size_t) flen, &v) == 0 &&
          v.ip_proto == 17 && v.sport == 443 && v.dport == 44444 &&
          v.payload_len == sizeof(m) && !memcmp(v.payload, &m, sizeof(m)),
          "UDP frame parsed with payload");

    memset(ipbuf, 0, sizeof(ipbuf));
    n = build_packet(ipbuf, sizeof(ipbuf), TG_P_TCP, src, dst,
                     443, 44445, 0x5447, &m, sizeof(m));
    check(n == 20 + 20 + 68, "TCP SYN packet length");
    check(csum(ipbuf, 20) == 0, "TCP IP checksum valid");
    check(l4_csum(src, dst, 6, ipbuf + 20, n - 20) == 0, "TCP checksum valid");
    flen = wrap_eth(ipbuf, n, frame, sizeof(frame));
    check(parse_frame_packet(frame, (size_t) flen, &v) == 0 &&
          v.ip_proto == 6 && (v.tcp_flags & 0x02) &&
          v.sport == 443 && v.dport == 44445 &&
          v.payload_len == sizeof(m) && !memcmp(v.payload, &m, sizeof(m)),
          "TCP SYN frame parsed with payload");

    memset(ipbuf, 0, sizeof(ipbuf));
    n = build_packet(ipbuf, sizeof(ipbuf), TG_P_ICMP, src, dst,
                     0, 0, 0x5447, &m, sizeof(m));
    check(n == 20 + 8 + 68, "ICMP packet length");
    check(csum(ipbuf, 20) == 0, "ICMP IP checksum valid");
    check(csum(ipbuf + 20, n - 20) == 0, "ICMP checksum valid");
    flen = wrap_eth(ipbuf, n, frame, sizeof(frame));
    check(parse_frame_packet(frame, (size_t) flen, &v) == 0 &&
          v.ip_proto == 1 && v.icmp_type == 8 && v.icmp_id == 0x5447 &&
          v.payload_len == sizeof(m) && !memcmp(v.payload, &m, sizeof(m)),
          "ICMP echo frame parsed with payload");

    if (failures) {
        printf("%d test(s) failed\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
