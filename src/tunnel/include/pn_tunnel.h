/* Lado lwIP do shim de rede, com tipos neutros: quem inclui isto não vê nenhum header de
 * socket (nem do PSP nem do lwIP), porque as constantes dos dois não batem (SOL_SOCKET,
 * MSG_*, timeval). Endereços e portas em ordem de rede. */
#ifndef PN_TUNNEL_H
#define PN_TUNNEL_H

#include <stddef.h>
#include <stdint.h>

enum pnt_opt {
    PNT_NONBLOCK,
    PNT_RCVTIMEO_MS,
    PNT_SNDTIMEO_MS,
    PNT_RCVBUF,
    PNT_REUSEADDR,
    PNT_TCP_NODELAY,
};

#define PNT_MSG_DONTWAIT 1
#define PNT_MSG_PEEK     2

int pnt_routes(uint32_t ip_be); /* túnel no ar e ip dentro do AllowedIPs */
int pnt_socket(int stream);
int pnt_bind(int fd, uint32_t ip_be, uint16_t port_be);
int pnt_connect(int fd, uint32_t ip_be, uint16_t port_be);
int pnt_send(int fd, const void *buf, size_t len, int flags);
int pnt_recv(int fd, void *buf, size_t len, int flags);
int pnt_sendto(int fd, const void *buf, size_t len, int flags, uint32_t ip_be, uint16_t port_be);
int pnt_recvfrom(int fd, void *buf, size_t len, int flags, uint32_t *ip_be, uint16_t *port_be);
int pnt_setopt(int fd, enum pnt_opt opt, int value);
int pnt_get_error(int fd, int *err);
int pnt_getsockname(int fd, uint32_t *ip_be, uint16_t *port_be);
/* Espera um socket ficar legível/gravável. Retorna 1 se algum ficou, 0 timeout, -1 erro. */
int pnt_wait(int fd, int want_read, int want_write, int timeout_ms, int *readable, int *writable);
int pnt_close(int fd);
int pnt_errno(void);

#endif
