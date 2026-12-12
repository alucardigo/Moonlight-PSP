/* Prova de ponta a ponta no Linux: sobe o túnel com um .conf do wg-quick e faz
 * GET /serverinfo no Sunshine pela API lwip_*, a mesma que o cliente PSP vai usar.
 *
 * uso: harness <arquivo.conf> [endpoint-override ip:porta]
 * O host testado é o primeiro AllowedIPs (/32). O override existe porque, rodando na
 * própria Oracle, o IP público dela não faz hairpin. */
#include "wg_tunnel.h"
#include "wgt_probe.h"

#include "lwip/sys.h"
#include "lwip/ip_addr.h"
#include "lwip/def.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    long n;
    char *buf;
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    rewind(f);
    buf = malloc((size_t)n + 1);
    if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n)
        buf[n] = '\0';
    else {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    struct wgt_config cfg;
    struct wgt_probe_result r;
    char err[128];
    char *text;
    u32_t t0;
    int rc;

    if (argc < 2) {
        fprintf(stderr, "uso: %s <conf> [endpoint ip:porta]\n", argv[0]);
        return 2;
    }
    text = read_file(argv[1]);
    if (!text || wgt_parse_conf(text, &cfg, err, sizeof(err)) != 0) {
        fprintf(stderr, "conf: %s\n", text ? err : "não abriu");
        return 2;
    }
    free(text);
    if (argc > 2) {
        char *colon = strchr(argv[2], ':');
        if (!colon)
            return 2;
        *colon = '\0';
        cfg.endpoint_ip = lwip_ntohl(ipaddr_addr(argv[2]));
        cfg.endpoint_port = (uint16_t)atoi(colon + 1);
    }

    t0 = sys_now();
    if (wgt_start(&cfg) != 0) {
        fprintf(stderr, "wgt_start falhou\n");
        return 1;
    }
    while (!wgt_is_up() && sys_now() - t0 < 10000)
        sys_msleep(20);
    if (!wgt_is_up()) {
        fprintf(stderr, "handshake não terminou em 10 s\n");
        return 1;
    }
    printf("handshake: %u ms\n", (unsigned)(sys_now() - t0));

    rc = wgt_probe_serverinfo(cfg.allowed_ip, 47989, &r);
    printf("serverinfo: rc=%d HTTP %d, %d bytes, %u ms, host %s\n",
           rc, r.http_status, r.bytes, (unsigned)r.elapsed_ms, r.hostname);
    wgt_stop();
    printf("parou limpo\n");
    return rc == 0 ? 0 : 1;
}
