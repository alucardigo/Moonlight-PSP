/* Incluído à força (-include) nos fontes do cliente que usam rede: troca as chamadas do
 * sceNetInet pelo shim, sem editar os arquivos. Os protótipos originais são declarados
 * antes dos #define, para nada mudar de tipo. */
#ifndef PN_REDIRECT_H
#define PN_REDIRECT_H

#include <pspnet_inet.h>
#include "pn_net.h"

#define sceNetInetSocket      pn_socket
#define sceNetInetBind        pn_bind
#define sceNetInetConnect     pn_connect
#define sceNetInetSend        pn_send
#define sceNetInetRecv        pn_recv
#define sceNetInetSendto      pn_sendto
#define sceNetInetRecvfrom    pn_recvfrom
#define sceNetInetSetsockopt  pn_setsockopt
#define sceNetInetGetsockopt  pn_getsockopt
#define sceNetInetGetsockname pn_getsockname
#define sceNetInetSelect      pn_select
#define sceNetInetClose       pn_close
#define sceNetInetGetErrno    pn_get_errno

#endif
