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
    uint32_t hello_spoof = inet_addr("198.51.100.77");    // e.g. Arvan CDN
    uint32_t probe_spoof = inet_addr("140.82.112.3");     // e.g. GitHub

    struct tg_msg m;
    tg_msg_build(&m, TG_TYPE_HELLO, real_ip, hello_spoof, probe_spoof,
                 1700000000ULL, 42, key, sizeof(key) - 1);
    check(sizeof(struct tg_msg) == 72, "message size is 72 bytes");

    const char *why = NULL;
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0, 0,
                        hello_spoof, 1700000000, 60, &why) == 0,
          "valid asymmetric HELLO accepted by broker");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_PROBE, 0, 0,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "wrong type rejected");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, real_ip + 1,
                        0, hello_spoof, 1700000000, 60, &why) != 0,
          "wrong real_ip rejected");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0, 0,
                        probe_spoof, 1700000000, 60, &why) != 0,
          "wire source mismatch rejected");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0,
                        probe_spoof, hello_spoof, 1700000000, 60, &why) == 0,
          "broker can accept HELLO with requested probe_spoof");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0,
                        hello_spoof, hello_spoof, 1700000000, 60, &why) != 0,
          "wrong expected probe spoof rejected");
    check(tg_msg_verify(&m, key, sizeof(key) - 1, TG_TYPE_HELLO, 0, 0,
                        hello_spoof, 1700000300, 60, &why) != 0,
          "expired timestamp rejected");

    uint8_t wrong_key[32];
    memset(wrong_key, 0x41, sizeof(wrong_key));
    check(tg_msg_verify(&m, wrong_key, sizeof(wrong_key), TG_TYPE_HELLO, 0, 0,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "wrong key rejected");

    struct tg_msg tampered = m;
    tampered.mac[0] ^= 1;
    check(tg_msg_verify(&tampered, key, sizeof(key) - 1, TG_TYPE_HELLO, 0, 0,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "tampered HMAC rejected");

    // PROBE leg: source spoof is the inbound (GitHub) address.
    struct tg_msg p;
    tg_msg_build(&p, TG_TYPE_PROBE, real_ip, probe_spoof, probe_spoof,
                 1700000000ULL, 43, key, sizeof(key) - 1);
    check(tg_msg_verify(&p, key, sizeof(key) - 1, TG_TYPE_PROBE, real_ip,
                        probe_spoof, probe_spoof, 1700000000, 60, &why) == 0,
          "valid PROBE accepted by beacon with expected spoof");
    check(tg_msg_verify(&p, key, sizeof(key) - 1, TG_TYPE_PROBE, real_ip,
                        hello_spoof, probe_spoof, 1700000000, 60, &why) != 0,
          "PROBE with unexpected spoof rejected");
    check(tg_msg_verify(&p, key, sizeof(key) - 1, TG_TYPE_PROBE, real_ip, 0,
                        hello_spoof, 1700000000, 60, &why) != 0,
          "PROBE wire source mismatch rejected");

    struct tg_msg bad_probe;
    tg_msg_build(&bad_probe, TG_TYPE_PROBE, real_ip, probe_spoof, hello_spoof,
                 1700000000ULL, 44, key, sizeof(key) - 1);
    check(tg_msg_verify(&bad_probe, key, sizeof(key) - 1, TG_TYPE_PROBE,
                        real_ip, 0, probe_spoof, 1700000000, 60, &why) != 0,
          "PROBE with differing src/probe spoof rejected");

    if (failures) {
        printf("%d test(s) failed\n", failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}
