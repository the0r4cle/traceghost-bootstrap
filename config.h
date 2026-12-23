// config.h — INI-style config for tg-beacon and tg-broker.
#ifndef TG_BOOT_CONFIG_H
#define TG_BOOT_CONFIG_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SPOOF_IPS 32

typedef struct {
    char   broker_ip[64];
    char   real_ip[64];
    char   hello_spoof_ip[64];  // egress spoof for HELLO (e.g. Arvan CDN)
    char   probe_spoof_ip[64];  // requested/expected PROBE source (e.g. GitHub)
    char   iface[32];
    char   key_file[256];
    int    hello_port;
    int    probe_port;
    int    sport;
    double interval;
    double timeout;
    long   max_skew;
    int    stay;
    int    verbose;
} BeaconCfg;

typedef struct {
    char   iface[32];
    char   key_file[256];
    int    hello_port;
    int    probe_port;
    int    sport;
    long   max_skew;
    int    probe_count;
    int    probe_interval_ms;
    int    min_interval_ms;
    int    once;
    int    verbose;
    char   probe_spoof_ip[MAX_SPOOF_IPS][64];
    int    n_probe_spoof;
} BrokerCfg;

static inline char *cfg_trim(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    if (*s == 0) return s;
    char *end = s + strlen(s) - 1;
    while (end > s && (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r'))
        *end-- = 0;
    return s;
}

static inline void cfg_copy(char *dst, size_t cap, const char *src) {
    if (!cap) return;
    strncpy(dst, src, cap - 1);
    dst[cap - 1] = 0;
}

static inline int cfg_bool(const char *s) {
    return (!strcmp(s, "1") || !strcmp(s, "yes") || !strcmp(s, "true") ||
            !strcmp(s, "on"));
}

static inline void beacon_defaults(BeaconCfg *c) {
    memset(c, 0, sizeof(*c));
    cfg_copy(c->key_file, sizeof(c->key_file), "psk.hex");
    c->hello_port = 44444;
    c->probe_port = 44445;
    c->sport = 443;
    c->interval = 2.0;
    c->timeout = 60.0;
    c->max_skew = 300;
}

static inline int load_beacon_cfg(const char *path, int explicit_path,
                                  BeaconCfg *c) {
    FILE *f = fopen(path, "r");
    if (!f) {
        if (explicit_path)
            fprintf(stderr, "[!] cannot open config '%s'\n", path);
        return -1;
    }
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *p = cfg_trim(line);
        if (*p == 0 || *p == '#') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = 0;
        char *key = cfg_trim(p), *val = cfg_trim(eq + 1);
        if      (!strcmp(key, "broker_ip"))       cfg_copy(c->broker_ip, sizeof(c->broker_ip), val);
        else if (!strcmp(key, "real_ip"))         cfg_copy(c->real_ip, sizeof(c->real_ip), val);
        else if (!strcmp(key, "hello_spoof_ip"))  cfg_copy(c->hello_spoof_ip, sizeof(c->hello_spoof_ip), val);
        else if (!strcmp(key, "probe_spoof_ip"))  cfg_copy(c->probe_spoof_ip, sizeof(c->probe_spoof_ip), val);
        else if (!strcmp(key, "iface"))           cfg_copy(c->iface, sizeof(c->iface), val);
        else if (!strcmp(key, "key_file"))        cfg_copy(c->key_file, sizeof(c->key_file), val);
        else if (!strcmp(key, "hello_port"))      c->hello_port = atoi(val);
        else if (!strcmp(key, "probe_port"))      c->probe_port = atoi(val);
        else if (!strcmp(key, "sport"))           c->sport = atoi(val);
        else if (!strcmp(key, "interval"))        c->interval = atof(val);
        else if (!strcmp(key, "timeout"))         c->timeout = atof(val);
        else if (!strcmp(key, "max_skew"))        c->max_skew = atol(val);
        else if (!strcmp(key, "stay"))            c->stay = cfg_bool(val);
        else if (!strcmp(key, "verbose"))         c->verbose = cfg_bool(val);
    }
    fclose(f);
    return 0;
}

static inline void broker_defaults(BrokerCfg *c) {
    memset(c, 0, sizeof(*c));
    cfg_copy(c->key_file, sizeof(c->key_file), "psk.hex");
    c->hello_port = 44444;
    c->probe_port = 44445;
    c->sport = 443;
    c->max_skew = 300;
    c->probe_count = 3;
    c->probe_interval_ms = 150;
    c->min_interval_ms = 1000;
}

static inline void broker_add_probe_spoof(BrokerCfg *c, const char *val) {
    char buf[256];
    cfg_copy(buf, sizeof(buf), val);
    for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
        char *t = cfg_trim(tok);
        if (!*t) continue;
        if (c->n_probe_spoof >= MAX_SPOOF_IPS) break;
        cfg_copy(c->probe_spoof_ip[c->n_probe_spoof],
                 sizeof(c->probe_spoof_ip[0]), t);
        c->n_probe_spoof++;
    }
}

static inline int load_broker_cfg(const char *path, int explicit_path,
                                  BrokerCfg *c) {
    FILE *f = fopen(path, "r");
    if (!f) {
        if (explicit_path)
            fprintf(stderr, "[!] cannot open config '%s'\n", path);
        return -1;
    }
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *p = cfg_trim(line);
        if (*p == 0 || *p == '#') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = 0;
        char *key = cfg_trim(p), *val = cfg_trim(eq + 1);
        if      (!strcmp(key, "iface"))             cfg_copy(c->iface, sizeof(c->iface), val);
        else if (!strcmp(key, "key_file"))          cfg_copy(c->key_file, sizeof(c->key_file), val);
        else if (!strcmp(key, "hello_port"))        c->hello_port = atoi(val);
        else if (!strcmp(key, "probe_port"))        c->probe_port = atoi(val);
        else if (!strcmp(key, "sport"))             c->sport = atoi(val);
        else if (!strcmp(key, "max_skew"))          c->max_skew = atol(val);
        else if (!strcmp(key, "probe_count"))       c->probe_count = atoi(val);
        else if (!strcmp(key, "probe_interval_ms")) c->probe_interval_ms = atoi(val);
        else if (!strcmp(key, "min_interval_ms"))   c->min_interval_ms = atoi(val);
        else if (!strcmp(key, "once"))              c->once = cfg_bool(val);
        else if (!strcmp(key, "verbose"))           c->verbose = cfg_bool(val);
        else if (!strcmp(key, "probe_spoof_ip"))    broker_add_probe_spoof(c, val);
    }
    fclose(f);
    return 0;
}

#endif
