/* Plataforma POSIX do túnel: só para testar a pilha no Linux antes de levar ao PSP. */
#include "wgt_platform.h"
#include "wireguard-platform.h"
#include "crypto.h"
#include "lwip/sys.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* O sys_arch unix do lwIP usa random() para porta local e ISN do TCP: sem semente, toda
 * execução repete os mesmos valores e o host recusa a conexão que ainda está em TIME_WAIT. */
void wgt_platform_init(void)
{
    unsigned int seed;
    if (getrandom(&seed, sizeof(seed), 0) == sizeof(seed))
        srandom(seed);
}

int wgt_platform_udp_open(void)
{
    return socket(AF_INET, SOCK_DGRAM, 0);
}

int wgt_platform_udp_send(int fd, uint32_t ip_be, uint16_t port, const void *buf, size_t len)
{
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = ip_be;
    to.sin_port = htons(port);
    return sendto(fd, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) == (ssize_t)len ? 0 : -1;
}

int wgt_platform_udp_recv(int fd, void *buf, size_t cap, uint32_t *ip_be, uint16_t *port, int timeout_ms)
{
    struct pollfd pfd = { fd, POLLIN, 0 };
    struct sockaddr_in from;
    socklen_t flen = sizeof(from);
    int r = poll(&pfd, 1, timeout_ms);
    if (r <= 0)
        return r;
    ssize_t n = recvfrom(fd, buf, cap, 0, (struct sockaddr *)&from, &flen);
    if (n < 0)
        return -1;
    *ip_be = from.sin_addr.s_addr;
    *port = ntohs(from.sin_port);
    return (int)n;
}

void wgt_platform_udp_close(int fd)
{
    if (fd >= 0)
        close(fd);
}

uint32_t wireguard_sys_now(void)
{
    return sys_now();
}

void wireguard_random_bytes(void *bytes, size_t size)
{
    uint8_t *p = bytes;
    while (size) {
        ssize_t n = getrandom(p, size, 0);
        if (n > 0) {
            p += n;
            size -= (size_t)n;
        }
    }
}

/* Relógio de parede de verdade: o gateway recusa handshake com tai64n que não cresce. */
void wireguard_tai64n_now(uint8_t *output)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    U64TO8_BIG(output + 0, 0x400000000000000aULL + (uint64_t)ts.tv_sec);
    U32TO8_BIG(output + 8, (uint32_t)ts.tv_nsec);
}

bool wireguard_is_under_load(void)
{
    return false;
}
