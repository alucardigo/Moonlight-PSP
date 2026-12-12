/* Plataforma PSP do túnel: UDP de fora pelo sceNetInet do firmware, relógio pelo RTC.
 *
 * Aleatório: no build do cliente (WGT_USE_CLIENT_ENTROPY) usa a mesma fonte que o cliente já
 * usa nas chaves TLS do pareamento (mbedtls_hardware_poll, jitter de timer + SHA-256). No
 * EBOOT de teste, sem mbedTLS, cai no SHA-1 sobre relógios abaixo, que é só para teste.
 * Melhoria para os dois: KIRK (comando 0x0E) via helper em modo kernel. */
#include "wgt_platform.h"
#include "wireguard-platform.h"
#include "crypto.h"
#include "lwip/sys.h"

#include <pspkernel.h>
#include <psprtc.h>
#include <psputils.h>
#include <pspnet_inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <errno.h>
#include <string.h>

/* Ticks do RTC (µs desde 0001-01-01 UTC) até 1970-01-01. */
#define RTC_UNIX_EPOCH_US 62135596800000000ULL

/* LWIP_RAND já vem de wireguard_random_bytes (relógios): nada a semear. */
void wgt_platform_init(void)
{
}

static int rcvtimeo_ms = -1; /* último SO_RCVTIMEO aplicado ao socket */

int wgt_platform_udp_open(void)
{
    struct sockaddr_in any;
    int fd;

    rcvtimeo_ms = -1;
    fd = sceNetInetSocket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return fd;
    /* bind já na abertura: a thread rx chama recvfrom antes do primeiro sendto, e recvfrom
     * em UDP sem bind volta EINVAL (visto no PPSSPP, que repassa ao Winsock). */
    memset(&any, 0, sizeof(any));
    any.sin_len = (uint8_t)sizeof(any);
    any.sin_family = AF_INET;
    if (sceNetInetBind(fd, (struct sockaddr *)&any, sizeof(any)) < 0) {
        sceNetInetClose(fd);
        return -1;
    }
    return fd;
}

int wgt_platform_udp_send(int fd, uint32_t ip_be, uint16_t port, const void *buf, size_t len)
{
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_len = (uint8_t)sizeof(to);
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = ip_be;
    to.sin_port = htons(port);
    return (int)sceNetInetSendto(fd, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) == (int)len ? 0 : -1;
}

/* recvfrom bloqueante com SO_RCVTIMEO, não select(): o autor do Moonlight-PSP registrou que
 * sceNetInetSelect volta 0 na hora no PSP real (network_me.c), e SO_RCVTIMEO é o caminho
 * provado no aparelho. O timeval tem de ser o SceNetInetTimeval de 8 bytes. */
int wgt_platform_udp_recv(int fd, void *buf, size_t cap, uint32_t *ip_be, uint16_t *port, int timeout_ms)
{
    struct sockaddr_in from;
    socklen_t flen = sizeof(from);
    int n, err;

    if (timeout_ms != rcvtimeo_ms) {
        SceNetInetTimeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        if (sceNetInetSetsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0)
            rcvtimeo_ms = timeout_ms;
    }
    memset(&from, 0, sizeof(from));
    from.sin_len = (uint8_t)sizeof(from);
    n = (int)sceNetInetRecvfrom(fd, buf, cap, 0, (struct sockaddr *)&from, &flen);
    if (n < 0) {
        err = sceNetInetGetErrno();
        return (err == EAGAIN || err == EWOULDBLOCK) ? 0 : -1;
    }
    *ip_be = from.sin_addr.s_addr;
    *port = ntohs(from.sin_port);
    return n;
}

void wgt_platform_udp_close(int fd)
{
    if (fd >= 0)
        sceNetInetClose(fd);
}

uint32_t wireguard_sys_now(void)
{
    return sys_now();
}

static u8 rng_state[20];
static u32 rng_counter;

#ifdef WGT_USE_CLIENT_ENTROPY
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen);

void wireguard_random_bytes(void *bytes, size_t size)
{
    size_t got = 0;
    mbedtls_hardware_poll(NULL, (unsigned char *)bytes, size, &got);
}
#else
/* Só para o EBOOT de teste: previsível para quem souber a hora do boot. */
void wireguard_random_bytes(void *bytes, size_t size)
{
    u8 *out = (u8 *)bytes;
    while (size) {
        struct {
            u8 prev[20];
            u32 counter;
            SceInt64 sys;
            u64 rtc;
        } in;
        size_t take;
        memcpy(in.prev, rng_state, sizeof(rng_state));
        in.counter = ++rng_counter;
        in.sys = sceKernelGetSystemTimeWide();
        sceRtcGetCurrentTick(&in.rtc);
        sceKernelUtilsSha1Digest((u8 *)&in, sizeof(in), rng_state);
        take = size < 16 ? size : 16; /* não expor o estado inteiro */
        memcpy(out, rng_state, take);
        out += take;
        size -= take;
    }
}
#endif

uint32_t wgt_psp_rand32(void)
{
    uint32_t v;
    wireguard_random_bytes(&v, sizeof(v));
    return v;
}

/* Relógio de parede do PSP: se estiver atrasado em relação ao último handshake deste peer,
 * o gateway recusa (proteção contra replay). Acertar a hora do PSP. */
void wireguard_tai64n_now(uint8_t *output)
{
    u64 tick = 0;
    u64 unix_us;
    sceRtcGetCurrentTick(&tick);
    unix_us = tick > RTC_UNIX_EPOCH_US ? tick - RTC_UNIX_EPOCH_US : 0;
    U64TO8_BIG(output + 0, 0x400000000000000aULL + unix_us / 1000000ULL);
    U32TO8_BIG(output + 8, (uint32_t)((unix_us % 1000000ULL) * 1000ULL));
}

bool wireguard_is_under_load(void)
{
    return false;
}
