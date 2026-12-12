/* Teste do shim no Linux: o nativo é POSIX, o túnel é o lwIP de verdade até o gateway.
 * uso (na Oracle): sudo ./test_shim /etc/wireguard/clients/psp.conf 127.0.0.1:51820
 * Prova: destino do túnel vai para o lwIP, destino local fica nativo, e as opções,
 * o select de um fd e o SO_ERROR funcionam dos dois lados. */
#include "pn_net.h"
#include "wg_tunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Host do Sunshine atrás do túnel: WGT_TEST_HOST=<ip> (o primeiro AllowedIPs do tunnel.conf). */
static const char *HOST;

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FALHOU linha %d: %s\n", __LINE__, #c); failures++; } } while (0)

static char *read_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    static char buf[1024];
    size_t n;
    if (!f)
        return NULL;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

static struct sockaddr_in addr(const char *ip, int port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

int main(int argc, char **argv)
{
    struct wgt_config cfg;
    char err[128], resp[1024];
    struct sockaddr_in a;

    HOST = getenv("WGT_TEST_HOST");
    if (!HOST) {
        fprintf(stderr, "defina WGT_TEST_HOST com o IP do Sunshine atrás do túnel\n");
        return 2;
    }
    struct timeval tv = { 5, 0 };
    int s, u, l, n, total = 0, so_err = -1;
    socklen_t len;

    if (argc < 3 || wgt_parse_conf(read_file(argv[1]) ? read_file(argv[1]) : "", &cfg, err, sizeof(err))) {
        fprintf(stderr, "uso: %s <conf> <endpoint ip:porta>\n", argv[0]);
        return 2;
    }
    {
        char *colon = strchr(argv[2], ':');
        struct in_addr ep;
        *colon = '\0';
        inet_pton(AF_INET, argv[2], &ep);
        cfg.endpoint_ip = ntohl(ep.s_addr);
        cfg.endpoint_port = (uint16_t)atoi(colon + 1);
    }

    /* 1. Sem túnel, tudo é nativo. */
    s = pn_socket(AF_INET, SOCK_STREAM, 0);
    a = addr(HOST, 47989);
    CHECK(pn_connect(s, (struct sockaddr *)&a, sizeof(a)) == 0); /* a Oracle alcança pelo Tailscale do kernel */
    CHECK(!pn_fd_is_tunnel(s));
    pn_close(s);

    CHECK(wgt_start(&cfg) == 0);
    for (int i = 0; i < 500 && !wgt_is_up(); i++)
        usleep(20000);
    CHECK(wgt_is_up());

    /* 2. TCP para o host: troca para o túnel, opção gravada antes da troca é reaplicada. */
    s = pn_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(pn_setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
    a = addr(HOST, 47989);
    CHECK(pn_connect(s, (struct sockaddr *)&a, sizeof(a)) == 0);
    CHECK(pn_fd_is_tunnel(s));
    {
        fd_set wr;
        struct timeval wait = { 2, 0 };
        FD_ZERO(&wr);
        FD_SET(s, &wr);
        CHECK(pn_select(s + 1, NULL, &wr, NULL, &wait) == 1 && FD_ISSET(s, &wr));
    }
    len = sizeof(so_err);
    CHECK(pn_getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0);
    {
        const char *req = "GET /serverinfo HTTP/1.0\r\n\r\n";
        CHECK(pn_send(s, req, strlen(req), 0) == (ssize_t)strlen(req));
    }
    while (total < (int)sizeof(resp) - 1 && (n = (int)pn_recv(s, resp + total, sizeof(resp) - 1 - total, 0)) > 0)
        total += n;
    resp[total] = '\0';
    CHECK(strncmp(resp, "HTTP/1.1 200", 12) == 0);
    CHECK(strstr(resp, "<hostname>") != NULL);
    {
        struct sockaddr_in me;
        char ip[16];
        len = sizeof(me);
        CHECK(pn_getsockname(s, (struct sockaddr *)&me, &len) == 0);
        inet_ntop(AF_INET, &me.sin_addr, ip, sizeof(ip));
        CHECK(strcmp(ip, "10.9.9.4") == 0);
    }
    CHECK(pn_close(s) == 0);

    /* 3. Destino fora do AllowedIPs continua nativo, mesmo com o túnel no ar. */
    l = socket(AF_INET, SOCK_STREAM, 0);
    a = addr("127.0.0.1", 0);
    bind(l, (struct sockaddr *)&a, sizeof(a));
    listen(l, 1);
    len = sizeof(a);
    getsockname(l, (struct sockaddr *)&a, &len);
    s = pn_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(pn_connect(s, (struct sockaddr *)&a, sizeof(a)) == 0);
    CHECK(!pn_fd_is_tunnel(s));
    pn_close(s);
    close(l);

    /* 4. UDP: sendto ao host troca para o túnel; erro do túnel aparece no errno do shim. */
    u = pn_socket(AF_INET, SOCK_DGRAM, 0);
    a = addr(HOST, 47998);
    CHECK(pn_sendto(u, "PING", 4, 0, (struct sockaddr *)&a, sizeof(a)) == 4);
    CHECK(pn_fd_is_tunnel(u));
    {
        char b[16];
        CHECK(pn_recv(u, b, sizeof(b), MSG_DONTWAIT) < 0 && (pn_get_errno() == EAGAIN || pn_get_errno() == EWOULDBLOCK));
    }
    pn_close(u);

    wgt_stop();
    if (failures) {
        printf("%d falha(s)\n", failures);
        return 1;
    }
    printf("test_shim: ok\n");
    return 0;
}
