/* Túnel WireGuard embutido: lwIP carrega o tráfego de dentro, a plataforma carrega o UDP de fora.
 *
 * Fluxo: o app lê um .conf no formato do wg-quick, chama wgt_start() e, quando wgt_is_up(),
 * fala com o host pelas funções lwip_* (lwip_socket/connect/send/recv) como falaria com
 * sceNetInet. Só existe um peer: o gateway. */
#ifndef WG_TUNNEL_H
#define WG_TUNNEL_H

#include <stddef.h>
#include <stdint.h>

#define WGT_KEY_B64_LEN 45 /* 44 caracteres base64 + NUL */

struct wgt_config {
    char private_key[WGT_KEY_B64_LEN];
    char peer_public_key[WGT_KEY_B64_LEN];
    uint32_t address;        /* IPv4 do PSP dentro do túnel, ordem de host */
    uint8_t address_prefix;
    uint32_t allowed_ip;     /* primeira rede de AllowedIPs, ordem de host */
    uint8_t allowed_prefix;
    uint32_t endpoint_ip;    /* gateway, ordem de host */
    uint16_t endpoint_port;
    uint16_t mtu;            /* 0 = 1280 */
    uint16_t keepalive;      /* segundos, 0 = desligado */
};

/* Lê o texto de um .conf do wg-quick. Retorna 0, ou -1 com a causa em err. */
int wgt_parse_conf(const char *text, struct wgt_config *out, char *err, size_t errlen);

/* Sobe a pilha (tcpip_init na primeira vez), o netif e o handshake. 0 = iniciado. */
int wgt_start(const struct wgt_config *cfg);

/* 1 se o túnel está ativo e ip (ordem de host) cai no AllowedIPs. Não trava o lwIP. */
int wgt_routes(uint32_t ip);

/* 1 quando o handshake com o gateway terminou e já dá para enviar. */
int wgt_is_up(void);

/* Derruba o peer, o netif e a thread de recepção. */
void wgt_stop(void);

#endif
