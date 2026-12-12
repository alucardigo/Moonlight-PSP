/* lwIP só para o tráfego de dentro do túnel: IPv4, TCP e UDP, sem Ethernet/ARP/DHCP/DNS.
 * API de sockets ligada: é ela que o shim de rede do cliente usa no lugar do sceNetInet. */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

#define NO_SYS                      0
#define LWIP_TCPIP_CORE_LOCKING     1
#define SYS_LIGHTWEIGHT_PROT        1

#define LWIP_SOCKET                 1
#define LWIP_COMPAT_SOCKETS         0
#define LWIP_POSIX_SOCKETS_IO_NAMES 0
#define LWIP_NETCONN                1
#define LWIP_SO_RCVTIMEO            1
#define LWIP_SO_SNDTIMEO            1
#define LWIP_NETIF_API              0

#define LWIP_IPV4                   1
#define LWIP_IPV6                   0
#define LWIP_ARP                    0
#define LWIP_ETHERNET               0
#define LWIP_DHCP                   0
#define LWIP_AUTOIP                 0
#define LWIP_ACD                    0
#define LWIP_DNS                    0
#define LWIP_IGMP                   0
#define LWIP_ICMP                   1
#define LWIP_RAW                    0
#define LWIP_UDP                    1
#define LWIP_TCP                    1

/* Memória: o PSP-3001 tem 64 MB, o cliente já usa boa parte para vídeo. */
#define MEM_ALIGNMENT               4
#define MEM_SIZE                    (96 * 1024)
#define PBUF_POOL_SIZE              48
#define PBUF_POOL_BUFSIZE           1536
#define MEMP_NUM_NETCONN            12
#define MEMP_NUM_TCP_PCB            8
#define MEMP_NUM_TCP_PCB_LISTEN     2
#define MEMP_NUM_UDP_PCB            8
#define MEMP_NUM_TCP_SEG            32

/* MTU do túnel 1280 (gateway): MSS = 1280 - 40. */
#define TCP_MSS                     1240
#define TCP_WND                     (8 * TCP_MSS)
#define TCP_SND_BUF                 (4 * TCP_MSS)
#define TCP_SND_QUEUELEN            (4 * TCP_SND_BUF / TCP_MSS)

#define TCPIP_MBOX_SIZE             32
#define TCPIP_THREAD_STACKSIZE      16384
#define TCPIP_THREAD_PRIO           1
#define DEFAULT_TCP_RECVMBOX_SIZE   16
#define DEFAULT_UDP_RECVMBOX_SIZE   64   /* rajadas de vídeo */
#define DEFAULT_ACCEPTMBOX_SIZE     4
#define DEFAULT_THREAD_STACKSIZE    8192
#define LWIP_NETCONN_SEM_PER_THREAD 0

/* wireguardif usa um timer próprio, além dos internos do lwIP. */
#define MEMP_NUM_SYS_TIMEOUT        (LWIP_NUM_SYS_TIMEOUT_INTERNAL + 4)

#define LWIP_STATS                  0
#define LWIP_DEBUG                  0

#endif
