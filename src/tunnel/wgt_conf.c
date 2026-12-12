/* Leitor do .conf do wg-quick, só com o que o túnel do PSP usa.
 * Sem DNS no PSP: Endpoint tem de ser IPv4 literal. PresharedKey é recusada em vez de
 * ignorada, para o handshake não falhar calado. */
#include "wg_tunnel.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum section { SEC_NONE, SEC_INTERFACE, SEC_PEER };

static void fail(char *err, size_t errlen, int line, const char *msg)
{
    if (err && errlen)
        snprintf(err, errlen, "linha %d: %s", line, msg);
}

static char *trim(char *s)
{
    char *end;
    while (isspace((unsigned char)*s))
        s++;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return s;
}

/* "a.b.c.d" -> ordem de host; para no primeiro caractere que não faz parte. */
static int parse_ipv4(const char *s, uint32_t *out, const char **rest)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        char *end;
        long part;
        if (!isdigit((unsigned char)*s))
            return -1;
        part = strtol(s, &end, 10);
        if (part < 0 || part > 255)
            return -1;
        v = (v << 8) | (uint32_t)part;
        s = end;
        if (i < 3) {
            if (*s != '.')
                return -1;
            s++;
        }
    }
    *out = v;
    if (rest)
        *rest = s;
    return 0;
}

static int parse_cidr(const char *s, uint32_t *ip, uint8_t *prefix)
{
    const char *rest;
    long p = 32;
    if (parse_ipv4(s, ip, &rest) != 0)
        return -1;
    if (*rest == '/') {
        char *end;
        p = strtol(rest + 1, &end, 10);
        if (p < 0 || p > 32)
            return -1;
        rest = end;
    }
    while (isspace((unsigned char)*rest))
        rest++;
    if (*rest && *rest != ',')
        return -1;
    *prefix = (uint8_t)p;
    return 0;
}

static int parse_u16(const char *s, uint16_t *out)
{
    char *end;
    long v = strtol(s, &end, 10);
    if (end == s || *end || v < 0 || v > 65535)
        return -1;
    *out = (uint16_t)v;
    return 0;
}

static int copy_key(char *dst, const char *src)
{
    if (strlen(src) != WGT_KEY_B64_LEN - 1)
        return -1;
    memcpy(dst, src, WGT_KEY_B64_LEN);
    return 0;
}

int wgt_parse_conf(const char *text, struct wgt_config *out, char *err, size_t errlen)
{
    char line[256];
    enum section sec = SEC_NONE;
    int lineno = 0, have_addr = 0, have_allowed = 0, have_endpoint = 0;
    const char *p = text;

    memset(out, 0, sizeof(*out));
    while (*p) {
        size_t n = strcspn(p, "\r\n");
        char *s, *eq, *key, *val;
        lineno++;
        if (n >= sizeof(line)) {
            fail(err, errlen, lineno, "linha longa demais");
            return -1;
        }
        memcpy(line, p, n);
        line[n] = '\0';
        p += n;
        if (*p == '\r')
            p++;
        if (*p == '\n')
            p++;

        s = line;
        if ((eq = strchr(s, '#')) != NULL)
            *eq = '\0';
        s = trim(s);
        if (!*s)
            continue;
        if (*s == '[') {
            if (!strcmp(s, "[Interface]"))
                sec = SEC_INTERFACE;
            else if (!strcmp(s, "[Peer]")) {
                if (sec == SEC_PEER) {
                    fail(err, errlen, lineno, "só um [Peer] é suportado");
                    return -1;
                }
                sec = SEC_PEER;
            } else {
                fail(err, errlen, lineno, "seção desconhecida");
                return -1;
            }
            continue;
        }
        eq = strchr(s, '=');
        if (!eq) {
            fail(err, errlen, lineno, "esperava Chave = valor");
            return -1;
        }
        *eq = '\0';
        key = trim(s);
        val = trim(eq + 1);

        if (sec == SEC_INTERFACE && !strcmp(key, "PrivateKey")) {
            if (copy_key(out->private_key, val)) { fail(err, errlen, lineno, "PrivateKey inválida"); return -1; }
        } else if (sec == SEC_INTERFACE && !strcmp(key, "Address")) {
            if (parse_cidr(val, &out->address, &out->address_prefix)) { fail(err, errlen, lineno, "Address inválido"); return -1; }
            have_addr = 1;
        } else if (sec == SEC_INTERFACE && !strcmp(key, "MTU")) {
            if (parse_u16(val, &out->mtu) || out->mtu < 576 || out->mtu > 1420) { fail(err, errlen, lineno, "MTU fora de 576..1420"); return -1; }
        } else if (sec == SEC_PEER && !strcmp(key, "PublicKey")) {
            if (copy_key(out->peer_public_key, val)) { fail(err, errlen, lineno, "PublicKey inválida"); return -1; }
        } else if (sec == SEC_PEER && !strcmp(key, "PresharedKey")) {
            fail(err, errlen, lineno, "PresharedKey não suportada");
            return -1;
        } else if (sec == SEC_PEER && !strcmp(key, "Endpoint")) {
            const char *rest;
            if (parse_ipv4(val, &out->endpoint_ip, &rest) || *rest != ':' ||
                parse_u16(rest + 1, &out->endpoint_port) || !out->endpoint_port) {
                fail(err, errlen, lineno, "Endpoint precisa ser IPv4:porta");
                return -1;
            }
            have_endpoint = 1;
        } else if (sec == SEC_PEER && !strcmp(key, "AllowedIPs")) {
            if (parse_cidr(val, &out->allowed_ip, &out->allowed_prefix)) { fail(err, errlen, lineno, "AllowedIPs inválido"); return -1; }
            have_allowed = 1;
        } else if (sec == SEC_PEER && !strcmp(key, "PersistentKeepalive")) {
            if (parse_u16(val, &out->keepalive)) { fail(err, errlen, lineno, "PersistentKeepalive inválido"); return -1; }
        } else if (sec == SEC_NONE) {
            fail(err, errlen, lineno, "chave fora de seção");
            return -1;
        }
        /* demais chaves (DNS, ListenPort...) não se aplicam ao PSP: ignoradas */
    }

    if (!out->private_key[0] || !have_addr) { fail(err, errlen, lineno, "[Interface] precisa de PrivateKey e Address"); return -1; }
    if (!out->peer_public_key[0] || !have_endpoint || !have_allowed) { fail(err, errlen, lineno, "[Peer] precisa de PublicKey, Endpoint e AllowedIPs"); return -1; }
    return 0;
}
