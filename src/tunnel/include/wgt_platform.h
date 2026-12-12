/* O que cada plataforma (POSIX para teste, PSP para valer) entrega ao túnel.
 * Além disto, a plataforma implementa as 4 funções de wireguard-platform.h
 * (relógio, aleatório, tai64n, carga). Endereços em ordem de rede. */
#ifndef WGT_PLATFORM_H
#define WGT_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

/* Chamada uma vez antes do tcpip_init (o lwIP sorteia a porta local já na inicialização). */
void wgt_platform_init(void);
int  wgt_platform_udp_open(void);
int  wgt_platform_udp_send(int fd, uint32_t ip_be, uint16_t port, const void *buf, size_t len);
/* >0 = bytes lidos, 0 = deu timeout, <0 = erro */
int  wgt_platform_udp_recv(int fd, void *buf, size_t cap, uint32_t *ip_be, uint16_t *port, int timeout_ms);
void wgt_platform_udp_close(int fd);

#endif
