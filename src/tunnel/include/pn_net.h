/* Shim de rede do cliente: mesmas assinaturas do sceNetInet, mas um socket cujo destino cai
 * no AllowedIPs do túnel passa a usar o lwIP. Todo o resto (descoberta na LAN, UPnP,
 * multicast) segue no sceNetInet sem mudança.
 *
 * O número do fd é sempre o do socket nativo, que fica aberto como reserva até o close:
 * assim o fd não é reaproveitado e o "sock + 1" do select continua valendo. */
#ifndef PN_NET_H
#define PN_NET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __PSP__
#include <pspnet_inet.h>
#include <sys/socket.h>
#include <sys/select.h>
typedef size_t pn_ssize;
typedef SceNetInetTimeval pn_timeval;
#else
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/types.h>
typedef ssize_t pn_ssize;
typedef struct timeval pn_timeval;
#endif

int      pn_socket(int domain, int type, int protocol);
int      pn_bind(int s, const struct sockaddr *addr, socklen_t len);
int      pn_connect(int s, const struct sockaddr *addr, socklen_t len);
pn_ssize pn_send(int s, const void *buf, size_t len, int flags);
pn_ssize pn_recv(int s, void *buf, size_t len, int flags);
pn_ssize pn_sendto(int s, const void *buf, size_t len, int flags, const struct sockaddr *to, socklen_t tolen);
pn_ssize pn_recvfrom(int s, void *buf, size_t len, int flags, struct sockaddr *from, socklen_t *fromlen);
int      pn_setsockopt(int s, int level, int name, const void *val, socklen_t len);
int      pn_getsockopt(int s, int level, int name, void *val, socklen_t *len);
int      pn_getsockname(int s, struct sockaddr *addr, socklen_t *len);
int      pn_select(int n, fd_set *rd, fd_set *wr, fd_set *ex, pn_timeval *tv);
int      pn_close(int s);
int      pn_get_errno(void);

/* Para log e teste: 1 se o fd está indo pelo túnel. */
int      pn_fd_is_tunnel(int s);

#endif
