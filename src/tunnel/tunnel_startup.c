/* Liga o túnel na partida do cliente, se houver tunnel.conf ao lado do config.ini.
 * Sem o arquivo, não faz nada: o cliente se comporta exatamente como o upstream. */
#include "tunnel_startup.h"
#include "wg_tunnel.h"

#include <pspkernel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TUNNEL_CONF_PATH "ms0:/PSP/SAVEDATA/Moonlight/tunnel.conf"
#define TUNNEL_UP_TIMEOUT_MS 8000

static char *read_small_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    size_t n;
    if (!f)
        return NULL;
    buf = malloc(2048);
    n = buf ? fread(buf, 1, 2047, f) : 0;
    fclose(f);
    if (!buf)
        return NULL;
    buf[n] = '\0';
    return buf;
}

int tunnel_startup(char *status, size_t status_len)
{
    struct wgt_config cfg;
    char err[96];
    static int started; /* main volta aqui ao reconectar o Wi-Fi: o túnel sobe uma vez só */
    char *text;
    int waited = 0, rc;

    if (started) {
        snprintf(status, status_len, wgt_is_up() ? "no ar" : "aguardando handshake");
        return 1;
    }
    text = read_small_file(TUNNEL_CONF_PATH);
    if (!text) {
        snprintf(status, status_len, "sem tunnel.conf");
        return 0;
    }
    rc = wgt_parse_conf(text, &cfg, err, sizeof(err));
    free(text);
    if (rc) {
        snprintf(status, status_len, "tunnel.conf: %s", err);
        return -1;
    }
    if (wgt_start(&cfg) != 0) {
        snprintf(status, status_len, "falha ao iniciar");
        return -1;
    }
    started = 1;
    while (!wgt_is_up() && waited < TUNNEL_UP_TIMEOUT_MS) {
        sceKernelDelayThread(50 * 1000);
        waited += 50;
    }
    if (!wgt_is_up()) {
        snprintf(status, status_len, "sem handshake em %d s (hora do PSP certa?)", TUNNEL_UP_TIMEOUT_MS / 1000);
        return -1;
    }
    snprintf(status, status_len, "no ar em %d ms", waited);
    return 1;
}
