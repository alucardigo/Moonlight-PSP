/* Túnel WireGuard embutido sobre lwIP, com o UDP de fora entregue pela plataforma.
 * Ver wg_tunnel.h. Tudo que mexe em estado do lwIP roda com o core lock, ou na thread
 * tcpip via tcpip_callback. */
#include "wg_tunnel.h"
#include "wgt_platform.h"

#include "lwip/tcpip.h"
#include "lwip/netif.h"
#include "lwip/ip.h"
#include "lwip/pbuf.h"
#include "lwip/udp.h"
#include "lwip/sys.h"
#include "lwip/mem.h"
#include "wireguardif.h"

#include <string.h>

/* Maior datagrama WireGuard que aceitamos: MTU interno máximo + 32 de cabeçalho/tag. */
#define WGT_MAX_DATAGRAM 1500
#define WGT_DEFAULT_MTU 1280
#define WGT_RX_POLL_MS 200

/* Definida em wireguardif.c (não está no header público). */
void wireguardif_network_rx(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *addr, u16_t port);

static struct netif wg_netif;
static u8_t wg_peer = WIREGUARDIF_INVALID_INDEX;
static int wg_sock = -1;
static volatile int wg_running;
static volatile int wg_rx_done = 1;
static int stack_ready;
static uint32_t route_net, route_mask; /* AllowedIPs, ordem de host */

static void ip_from_host(ip_addr_t *dst, uint32_t host_order)
{
    IP_ADDR4(dst, (host_order >> 24) & 0xff, (host_order >> 16) & 0xff,
             (host_order >> 8) & 0xff, host_order & 0xff);
}

static void mask_from_prefix(ip_addr_t *dst, uint8_t prefix)
{
    uint32_t m = prefix ? 0xffffffffu << (32 - prefix) : 0;
    ip_from_host(dst, m);
}

/* Chamada pelo wireguardif, na thread tcpip, para cada datagrama cifrado. */
err_t wireguardif_transport_send(struct pbuf *q, const ip_addr_t *ip, u16_t port)
{
    static u8_t buf[WGT_MAX_DATAGRAM];
    u16_t len = pbuf_copy_partial(q, buf, sizeof(buf), 0);
    if (len != q->tot_len)
        return ERR_BUF;
    if (wgt_platform_udp_send(wg_sock, ip_2_ip4(ip)->addr, port, buf, len) != 0)
        return ERR_IF;
    return ERR_OK;
}

struct rx_msg {
    struct pbuf *p;
    ip_addr_t addr;
    u16_t port;
};

static void rx_in_tcpip(void *arg)
{
    struct rx_msg *m = (struct rx_msg *)arg;
    if (wg_running && wg_netif.state)
        wireguardif_network_rx(wg_netif.state, NULL, m->p, &m->addr, m->port); /* libera o pbuf */
    else
        pbuf_free(m->p);
    mem_free(m);
}

/* Lê o UDP de fora e entrega cada datagrama ao wireguardif dentro da thread tcpip. */
static void rx_thread(void *arg)
{
    static u8_t buf[WGT_MAX_DATAGRAM];
    LWIP_UNUSED_ARG(arg);
    while (wg_running) {
        uint32_t ip_be;
        uint16_t port;
        int n = wgt_platform_udp_recv(wg_sock, buf, sizeof(buf), &ip_be, &port, WGT_RX_POLL_MS);
        if (n < 0) {
            sys_msleep(10); /* erro duro: sem a pausa a thread gira e trava o resto do PSP */
            continue;
        }
        if (n == 0)
            continue;
        struct rx_msg *m = (struct rx_msg *)mem_malloc(sizeof(*m));
        if (!m)
            continue;
        m->p = pbuf_alloc(PBUF_RAW, (u16_t)n, PBUF_RAM); /* contíguo: wireguardif lê só p->payload */
        if (!m->p) {
            mem_free(m);
            continue;
        }
        memcpy(m->p->payload, buf, (size_t)n);
        ip_addr_set_ip4_u32(&m->addr, ip_be);
        m->port = port;
        if (tcpip_callback(rx_in_tcpip, m) != ERR_OK) {
            pbuf_free(m->p);
            mem_free(m);
        }
    }
    wg_rx_done = 1;
}

int wgt_start(const struct wgt_config *cfg)
{
    ip_addr_t ip, mask, gw;
    struct wireguardif_init_data init;
    struct wireguardif_peer peer;
    int ok = 0;

    if (wg_running)
        return -1;
    if (!stack_ready) {
        wgt_platform_init();
        tcpip_init(NULL, NULL);
        stack_ready = 1;
    }
    wg_sock = wgt_platform_udp_open();
    if (wg_sock < 0)
        return -1;

    ip_from_host(&ip, cfg->address);
    mask_from_prefix(&mask, cfg->address_prefix);
    ip_addr_set_zero(&gw);

    memset(&init, 0, sizeof(init));
    init.private_key = cfg->private_key;

    route_mask = cfg->allowed_prefix ? 0xffffffffu << (32 - cfg->allowed_prefix) : 0;
    route_net = cfg->allowed_ip & route_mask;

    wg_running = 1;
    LOCK_TCPIP_CORE();
    if (netif_add(&wg_netif, ip_2_ip4(&ip), ip_2_ip4(&mask), ip_2_ip4(&gw), &init,
                  wireguardif_init, ip_input)) {
        wg_netif.mtu = cfg->mtu ? cfg->mtu : WGT_DEFAULT_MTU;
        netif_set_up(&wg_netif);
        netif_set_default(&wg_netif); /* única interface do lwIP: tudo que ele envia vai pelo túnel */

        wireguardif_peer_init(&peer);
        peer.public_key = cfg->peer_public_key;
        peer.preshared_key = NULL;
        ip_from_host(&peer.allowed_ip, cfg->allowed_ip);
        mask_from_prefix(&peer.allowed_mask, cfg->allowed_prefix);
        ip_from_host(&peer.endpoint_ip, cfg->endpoint_ip);
        peer.endport_port = cfg->endpoint_port;
        peer.keep_alive = cfg->keepalive ? cfg->keepalive : WIREGUARDIF_KEEPALIVE_DEFAULT;
        ok = wireguardif_add_peer(&wg_netif, &peer, &wg_peer) == ERR_OK &&
             wireguardif_connect(&wg_netif, wg_peer) == ERR_OK;
        if (!ok)
            netif_remove(&wg_netif);
    }
    UNLOCK_TCPIP_CORE();

    if (!ok) {
        wg_running = 0;
        wgt_platform_udp_close(wg_sock);
        wg_sock = -1;
        return -1;
    }
    wg_rx_done = 0;
    sys_thread_new("wgt_rx", rx_thread, NULL, 8192, TCPIP_THREAD_PRIO);
    return 0;
}

int wgt_routes(uint32_t ip)
{
    return wg_running && (ip & route_mask) == route_net;
}

int wgt_is_up(void)
{
    ip_addr_t cur;
    u16_t port;
    int up;
    if (!wg_running)
        return 0;
    LOCK_TCPIP_CORE();
    up = wireguardif_peer_is_up(&wg_netif, wg_peer, &cur, &port) == ERR_OK;
    UNLOCK_TCPIP_CORE();
    return up;
}

void wgt_stop(void)
{
    if (!wg_running)
        return;
    wg_running = 0;
    while (!wg_rx_done)
        sys_msleep(WGT_RX_POLL_MS / 4);
    LOCK_TCPIP_CORE();
    wireguardif_disconnect(&wg_netif, wg_peer);
    wireguardif_remove_peer(&wg_netif, wg_peer);
    netif_set_down(&wg_netif);
    netif_remove(&wg_netif);
    wireguardif_shutdown(&wg_netif);
    UNLOCK_TCPIP_CORE();
    wg_peer = WIREGUARDIF_INVALID_INDEX;
    wgt_platform_udp_close(wg_sock);
    wg_sock = -1;
}
