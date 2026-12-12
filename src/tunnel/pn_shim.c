/* Lado nativo do shim (ver pn_net.h). No PSP o nativo é o sceNetInet; no teste em Linux,
 * os sockets POSIX. Este arquivo não pode receber o pn_redirect.h.
 *
 * Um socket nasce nativo. No primeiro connect/sendto para um destino do túnel ele é
 * "trocado": cria o socket lwIP, reaplica as opções e o bind gravados, e daí em diante
 * toda chamada daquele fd vai para o lwIP. */
#include "pn_net.h"
#include "pn_tunnel.h"

#include <errno.h>
#include <string.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#ifdef __PSP__
#include <pspthreadman.h>
#define N_socket      sceNetInetSocket
#define N_bind        sceNetInetBind
#define N_connect     sceNetInetConnect
#define N_send        sceNetInetSend
#define N_recv        sceNetInetRecv
#define N_sendto      sceNetInetSendto
#define N_recvfrom    sceNetInetRecvfrom
#define N_setsockopt  sceNetInetSetsockopt
#define N_getsockopt  sceNetInetGetsockopt
#define N_getsockname sceNetInetGetsockname
#define N_select      sceNetInetSelect
#define N_close       sceNetInetClose
#define N_errno()     sceNetInetGetErrno()
#define THREAD_ID()   ((long)sceKernelGetThreadId())
#define HAS_SIN_LEN 1
#else
#include <pthread.h>
#include <unistd.h>
#define N_socket      socket
#define N_bind        bind
#define N_connect     connect
#define N_send        send
#define N_recv        recv
#define N_sendto      sendto
#define N_recvfrom    recvfrom
#define N_setsockopt  setsockopt
#define N_getsockopt  getsockopt
#define N_getsockname getsockname
#define N_select      select
#define N_close       close
#define N_errno()     errno
#define THREAD_ID()   ((long)pthread_self())
#define HAS_SIN_LEN 0
#endif

#ifndef SO_NONBLOCK
#define SO_NONBLOCK -1 /* não existe fora do PSP */
#endif

#define PN_MAX_FD 64

struct pn_sock {
    uint8_t used, tunnel, stream, bound;
    int lfd;
    uint16_t bind_port_be;
    /* opções gravadas para reaplicar na troca; -1 = nunca definida */
    int nonblock, rcvtimeo_ms, sndtimeo_ms, rcvbuf, reuse, nodelay;
};

static struct pn_sock socks[PN_MAX_FD];

/* errno por thread: o cliente usa sockets em várias threads ao mesmo tempo. */
#define PN_ERR_SLOTS 16
static struct { long thid; int tunnel, err; } errs[PN_ERR_SLOTS];

static void note_errno(int tunnel, int err)
{
    long me = THREAD_ID();
    int i, free_slot = -1;
    for (i = 0; i < PN_ERR_SLOTS; i++) {
        if (errs[i].thid == me) {
            errs[i].tunnel = tunnel;
            errs[i].err = err;
            return;
        }
        if (!errs[i].thid && free_slot < 0)
            free_slot = i;
    }
    if (free_slot >= 0) {
        errs[free_slot].thid = me;
        errs[free_slot].tunnel = tunnel;
        errs[free_slot].err = err;
    }
}

int pn_get_errno(void)
{
    long me = THREAD_ID();
    for (int i = 0; i < PN_ERR_SLOTS; i++)
        if (errs[i].thid == me && errs[i].tunnel)
            return errs[i].err;
    return N_errno();
}

static struct pn_sock *get(int s)
{
    return (s >= 0 && s < PN_MAX_FD && socks[s].used) ? &socks[s] : NULL;
}

static struct pn_sock *tun(int s)
{
    struct pn_sock *p = get(s);
    return (p && p->tunnel) ? p : NULL;
}

/* Resultado de uma chamada ao lwIP: grava o errno desta thread e devolve r. */
static int tret(int r)
{
    note_errno(1, r < 0 ? pnt_errno() : 0);
    return r;
}

static int native_ret(int r)
{
    note_errno(0, 0);
    return r;
}

static int parse_addr(const struct sockaddr *a, uint32_t *ip_be, uint16_t *port_be)
{
    const struct sockaddr_in *in = (const struct sockaddr_in *)a;
    if (!a || in->sin_family != AF_INET)
        return -1;
    *ip_be = in->sin_addr.s_addr;
    *port_be = in->sin_port;
    return 0;
}

static void build_addr(struct sockaddr *a, socklen_t *len, uint32_t ip_be, uint16_t port_be)
{
    struct sockaddr_in in;
    memset(&in, 0, sizeof(in));
#if HAS_SIN_LEN
    in.sin_len = sizeof(in);
#endif
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = ip_be;
    in.sin_port = port_be;
    if (a && len) {
        socklen_t n = *len < (socklen_t)sizeof(in) ? *len : (socklen_t)sizeof(in);
        memcpy(a, &in, n);
        *len = sizeof(in);
    }
}

static int timeval_ms(const void *val, socklen_t len)
{
    const pn_timeval *tv = (const pn_timeval *)val;
    if (len < (socklen_t)sizeof(*tv))
        return -1;
    return (int)(tv->tv_sec * 1000 + tv->tv_usec / 1000);
}

/* Passa o fd para o lwIP. O socket nativo continua aberto, só reservando o número. */
static int switch_to_tunnel(struct pn_sock *p)
{
    int lfd = pnt_socket(p->stream);
    if (lfd < 0)
        return -1;
    if (p->nonblock >= 0) pnt_setopt(lfd, PNT_NONBLOCK, p->nonblock);
    if (p->rcvtimeo_ms >= 0) pnt_setopt(lfd, PNT_RCVTIMEO_MS, p->rcvtimeo_ms);
    if (p->sndtimeo_ms >= 0) pnt_setopt(lfd, PNT_SNDTIMEO_MS, p->sndtimeo_ms);
    if (p->rcvbuf >= 0) pnt_setopt(lfd, PNT_RCVBUF, p->rcvbuf);
    if (p->reuse >= 0) pnt_setopt(lfd, PNT_REUSEADDR, p->reuse);
    if (p->nodelay >= 0) pnt_setopt(lfd, PNT_TCP_NODELAY, p->nodelay);
    if (p->bound && p->bind_port_be)
        pnt_bind(lfd, 0, p->bind_port_be);
    p->lfd = lfd;
    p->tunnel = 1;
    return 0;
}

static int maybe_switch(struct pn_sock *p, uint32_t ip_be)
{
    if (!p || p->tunnel || !pnt_routes(ip_be))
        return 0;
    return switch_to_tunnel(p);
}

int pn_socket(int domain, int type, int protocol)
{
    int s = N_socket(domain, type, protocol);
    if (s >= 0 && s < PN_MAX_FD) {
        struct pn_sock *p = &socks[s];
        memset(p, 0, sizeof(*p));
        p->used = 1;
        p->stream = (type == SOCK_STREAM);
        p->lfd = -1;
        p->nonblock = p->rcvtimeo_ms = p->sndtimeo_ms = p->rcvbuf = p->reuse = p->nodelay = -1;
    }
    return native_ret(s);
}

int pn_bind(int s, const struct sockaddr *addr, socklen_t len)
{
    struct pn_sock *p = get(s);
    uint32_t ip;
    uint16_t port = 0;
    int parsed = parse_addr(addr, &ip, &port) == 0;
    if (p && parsed) {
        p->bound = 1;
        p->bind_port_be = port;
    }
    if (p && p->tunnel)
        return tret(pnt_bind(p->lfd, 0, port));
    return native_ret(N_bind(s, addr, len));
}

int pn_connect(int s, const struct sockaddr *addr, socklen_t len)
{
    struct pn_sock *p = get(s);
    uint32_t ip;
    uint16_t port;
    if (p && parse_addr(addr, &ip, &port) == 0) {
        if (maybe_switch(p, ip) != 0)
            return tret(-1);
        if (p->tunnel)
            return tret(pnt_connect(p->lfd, ip, port));
    }
    return native_ret(N_connect(s, addr, len));
}

static int flags_to_neutral(int flags)
{
    return ((flags & MSG_DONTWAIT) ? PNT_MSG_DONTWAIT : 0) | ((flags & MSG_PEEK) ? PNT_MSG_PEEK : 0);
}

pn_ssize pn_send(int s, const void *buf, size_t len, int flags)
{
    struct pn_sock *p = tun(s);
    if (p)
        return (pn_ssize)tret(pnt_send(p->lfd, buf, len, flags_to_neutral(flags)));
    return (pn_ssize)native_ret((int)N_send(s, buf, len, flags));
}

pn_ssize pn_recv(int s, void *buf, size_t len, int flags)
{
    struct pn_sock *p = tun(s);
    if (p)
        return (pn_ssize)tret(pnt_recv(p->lfd, buf, len, flags_to_neutral(flags)));
    return (pn_ssize)native_ret((int)N_recv(s, buf, len, flags));
}

pn_ssize pn_sendto(int s, const void *buf, size_t len, int flags, const struct sockaddr *to, socklen_t tolen)
{
    struct pn_sock *p = get(s);
    uint32_t ip;
    uint16_t port;
    if (p && to && parse_addr(to, &ip, &port) == 0) {
        if (maybe_switch(p, ip) != 0)
            return (pn_ssize)tret(-1);
        if (p->tunnel)
            return (pn_ssize)tret(pnt_sendto(p->lfd, buf, len, flags_to_neutral(flags), ip, port));
    } else if (p && p->tunnel) {
        return (pn_ssize)tret(pnt_send(p->lfd, buf, len, flags_to_neutral(flags)));
    }
    return (pn_ssize)native_ret((int)N_sendto(s, buf, len, flags, to, tolen));
}

pn_ssize pn_recvfrom(int s, void *buf, size_t len, int flags, struct sockaddr *from, socklen_t *fromlen)
{
    struct pn_sock *p = tun(s);
    if (p) {
        uint32_t ip = 0;
        uint16_t port = 0;
        int n = tret(pnt_recvfrom(p->lfd, buf, len, flags_to_neutral(flags), &ip, &port));
        if (n >= 0)
            build_addr(from, fromlen, ip, port);
        return (pn_ssize)n;
    }
    return (pn_ssize)native_ret((int)N_recvfrom(s, buf, len, flags, from, fromlen));
}

/* Grava a opção (para reaplicar na troca) e, se já está no túnel, aplica no lwIP.
 * Devolve 1 se é uma das opções que o túnel entende. */
static int record_opt(struct pn_sock *p, int level, int name, const void *val, socklen_t len)
{
    int v = (val && len >= (socklen_t)sizeof(int)) ? *(const int *)val : 0;
    int *slot = NULL;
    enum pnt_opt opt = PNT_NONBLOCK;

    if (level == SOL_SOCKET && name == SO_NONBLOCK) {
        slot = &p->nonblock; opt = PNT_NONBLOCK; v = v != 0;
    } else if (level == SOL_SOCKET && (name == SO_RCVTIMEO || name == SO_SNDTIMEO)) {
        v = timeval_ms(val, len);
        if (v < 0)
            return 0;
        slot = name == SO_RCVTIMEO ? &p->rcvtimeo_ms : &p->sndtimeo_ms;
        opt = name == SO_RCVTIMEO ? PNT_RCVTIMEO_MS : PNT_SNDTIMEO_MS;
    } else if (level == SOL_SOCKET && name == SO_RCVBUF) {
        slot = &p->rcvbuf; opt = PNT_RCVBUF;
    } else if (level == SOL_SOCKET && name == SO_REUSEADDR) {
        slot = &p->reuse; opt = PNT_REUSEADDR;
    } else if (level == IPPROTO_TCP && name == TCP_NODELAY) {
        slot = &p->nodelay; opt = PNT_TCP_NODELAY;
    }
    if (!slot)
        return 0;
    *slot = v;
    if (p->tunnel)
        pnt_setopt(p->lfd, opt, v);
    return 1;
}

int pn_setsockopt(int s, int level, int name, const void *val, socklen_t len)
{
    struct pn_sock *p = get(s);
    if (p)
        record_opt(p, level, name, val, len);
    if (p && p->tunnel)
        return native_ret(0); /* desconhecidas (multicast, linger) não se aplicam ao túnel */
    return native_ret(N_setsockopt(s, level, name, val, len));
}

int pn_getsockopt(int s, int level, int name, void *val, socklen_t *len)
{
    struct pn_sock *p = tun(s);
    if (p) {
        int v = 0;
        if (level == SOL_SOCKET && name == SO_ERROR) {
            if (pnt_get_error(p->lfd, &v) != 0)
                return tret(-1);
        } else if (level == SOL_SOCKET && name == SO_RCVBUF) {
            v = p->rcvbuf;
        }
        if (val && len && *len >= (socklen_t)sizeof(int)) {
            *(int *)val = v;
            *len = sizeof(int);
        }
        return tret(0);
    }
    return native_ret(N_getsockopt(s, level, name, val, len));
}

int pn_getsockname(int s, struct sockaddr *addr, socklen_t *len)
{
    struct pn_sock *p = tun(s);
    if (p) {
        uint32_t ip;
        uint16_t port;
        if (pnt_getsockname(p->lfd, &ip, &port) != 0)
            return tret(-1);
        build_addr(addr, len, ip, port);
        return tret(0);
    }
    return native_ret(N_getsockname(s, addr, len));
}

/* O cliente só faz select de um socket por vez ("sock + 1"). Se esse socket está no túnel,
 * espera no lwIP; senão, select nativo intacto. */
int pn_select(int n, fd_set *rd, fd_set *wr, fd_set *ex, pn_timeval *tv)
{
    int fd, found = -1, count = 0;
    for (fd = 0; fd < n && fd < PN_MAX_FD; fd++) {
        if ((rd && FD_ISSET(fd, rd)) || (wr && FD_ISSET(fd, wr))) {
            count++;
            if (tun(fd))
                found = fd;
        }
    }
    if (found >= 0 && count == 1) {
        int want_r = rd && FD_ISSET(found, rd), want_w = wr && FD_ISSET(found, wr);
        int readable = 0, writable = 0, r;
        int ms = tv ? (int)(tv->tv_sec * 1000 + tv->tv_usec / 1000) : -1;
        r = pnt_wait(socks[found].lfd, want_r, want_w, ms, &readable, &writable);
        if (rd) { FD_ZERO(rd); if (readable) FD_SET(found, rd); }
        if (wr) { FD_ZERO(wr); if (writable) FD_SET(found, wr); }
        if (ex) FD_ZERO(ex);
        return tret(r < 0 ? -1 : readable + writable);
    }
    return native_ret(N_select(n, rd, wr, ex, tv));
}

int pn_close(int s)
{
    struct pn_sock *p = get(s);
    if (p) {
        if (p->tunnel)
            pnt_close(p->lfd);
        memset(p, 0, sizeof(*p));
    }
    return native_ret(N_close(s));
}

int pn_fd_is_tunnel(int s)
{
    return tun(s) != NULL;
}
