/* Lado lwIP do shim: traduz as chamadas neutras de pn_tunnel.h para lwip_*. */
#include "pn_tunnel.h"
#include "wg_tunnel.h"

#include "lwip/sockets.h"
#include "lwip/errno.h"

#include <string.h>

static int msg_flags(int flags)
{
    return ((flags & PNT_MSG_DONTWAIT) ? MSG_DONTWAIT : 0) | ((flags & PNT_MSG_PEEK) ? MSG_PEEK : 0);
}

static void fill(struct sockaddr_in *a, uint32_t ip_be, uint16_t port_be)
{
    memset(a, 0, sizeof(*a));
    a->sin_len = sizeof(*a);
    a->sin_family = AF_INET;
    a->sin_addr.s_addr = ip_be;
    a->sin_port = port_be;
}

int pnt_routes(uint32_t ip_be)
{
    /* Só a configuração decide: antes do handshake terminar o lwIP segura/retransmite o TCP. */
    return wgt_routes(lwip_ntohl(ip_be));
}

int pnt_socket(int stream)
{
    return lwip_socket(AF_INET, stream ? SOCK_STREAM : SOCK_DGRAM, 0);
}

int pnt_bind(int fd, uint32_t ip_be, uint16_t port_be)
{
    struct sockaddr_in a;
    fill(&a, ip_be, port_be);
    return lwip_bind(fd, (struct sockaddr *)&a, sizeof(a));
}

int pnt_connect(int fd, uint32_t ip_be, uint16_t port_be)
{
    struct sockaddr_in a;
    fill(&a, ip_be, port_be);
    return lwip_connect(fd, (struct sockaddr *)&a, sizeof(a));
}

int pnt_send(int fd, const void *buf, size_t len, int flags)
{
    return (int)lwip_send(fd, buf, len, msg_flags(flags));
}

int pnt_recv(int fd, void *buf, size_t len, int flags)
{
    return (int)lwip_recv(fd, buf, len, msg_flags(flags));
}

int pnt_sendto(int fd, const void *buf, size_t len, int flags, uint32_t ip_be, uint16_t port_be)
{
    struct sockaddr_in a;
    fill(&a, ip_be, port_be);
    return (int)lwip_sendto(fd, buf, len, msg_flags(flags), (struct sockaddr *)&a, sizeof(a));
}

int pnt_recvfrom(int fd, void *buf, size_t len, int flags, uint32_t *ip_be, uint16_t *port_be)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    int n;
    memset(&a, 0, sizeof(a));
    n = (int)lwip_recvfrom(fd, buf, len, msg_flags(flags), (struct sockaddr *)&a, &alen);
    if (n >= 0) {
        *ip_be = a.sin_addr.s_addr;
        *port_be = a.sin_port;
    }
    return n;
}

int pnt_setopt(int fd, enum pnt_opt opt, int value)
{
    struct timeval tv;
    switch (opt) {
    case PNT_NONBLOCK: {
        int on = value != 0;
        return lwip_ioctl(fd, FIONBIO, &on);
    }
    case PNT_RCVTIMEO_MS:
    case PNT_SNDTIMEO_MS:
        tv.tv_sec = value / 1000;
        tv.tv_usec = (value % 1000) * 1000;
        return lwip_setsockopt(fd, SOL_SOCKET, opt == PNT_RCVTIMEO_MS ? SO_RCVTIMEO : SO_SNDTIMEO,
                               &tv, sizeof(tv));
    case PNT_RCVBUF:
#if LWIP_SO_RCVBUF
        return lwip_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &value, sizeof(value));
#else
        return 0;
#endif
    case PNT_REUSEADDR:
#if SO_REUSE
        return lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &value, sizeof(value));
#else
        return 0;
#endif
    case PNT_TCP_NODELAY:
        return lwip_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value));
    }
    return 0;
}

int pnt_get_error(int fd, int *err)
{
    socklen_t len = sizeof(*err);
    return lwip_getsockopt(fd, SOL_SOCKET, SO_ERROR, err, &len);
}

int pnt_getsockname(int fd, uint32_t *ip_be, uint16_t *port_be)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    if (lwip_getsockname(fd, (struct sockaddr *)&a, &alen) != 0)
        return -1;
    *ip_be = a.sin_addr.s_addr;
    *port_be = a.sin_port;
    return 0;
}

int pnt_wait(int fd, int want_read, int want_write, int timeout_ms, int *readable, int *writable)
{
    fd_set rd, wr;
    struct timeval tv;
    int r;
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    if (want_read)
        FD_SET(fd, &rd);
    if (want_write)
        FD_SET(fd, &wr);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    r = lwip_select(fd + 1, want_read ? &rd : NULL, want_write ? &wr : NULL, NULL, timeout_ms < 0 ? NULL : &tv);
    *readable = r > 0 && want_read && FD_ISSET(fd, &rd);
    *writable = r > 0 && want_write && FD_ISSET(fd, &wr);
    return r < 0 ? -1 : (*readable || *writable);
}

int pnt_close(int fd)
{
    return lwip_close(fd);
}

int pnt_errno(void)
{
    return errno;
}
