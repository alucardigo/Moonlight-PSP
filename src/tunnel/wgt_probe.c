/* Teste de fumaça do túnel: GET /serverinfo no Sunshine pela API lwip_*.
 * Usado pelo harness Linux e pelo EBOOT de teste do PSP. */
#include "wgt_probe.h"

#include "lwip/sockets.h"
#include "lwip/sys.h"

#include <stdio.h>
#include <string.h>

int wgt_probe_serverinfo(uint32_t host, uint16_t port, struct wgt_probe_result *r)
{
    char req[96], resp[2048];
    struct sockaddr_in addr;
    int s, n, total = 0;
    u32_t t0 = sys_now();
    char *p, *e;

    memset(r, 0, sizeof(*r));
    s = lwip_socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    {
        struct timeval tv = { 5, 0 };
        lwip_setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = lwip_htons(port);
    addr.sin_addr.s_addr = lwip_htonl(host);
    if (lwip_connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        lwip_close(s);
        return -2;
    }
    n = snprintf(req, sizeof(req), "GET /serverinfo HTTP/1.0\r\n\r\n");
    lwip_send(s, req, (size_t)n, 0);
    while (total < (int)sizeof(resp) - 1 &&
           (n = lwip_recv(s, resp + total, sizeof(resp) - 1 - (size_t)total, 0)) > 0)
        total += n;
    resp[total] = '\0';
    lwip_close(s);
    r->elapsed_ms = sys_now() - t0;
    r->bytes = total;

    if (sscanf(resp, "HTTP/%*s %d", &r->http_status) != 1)
        return -3;
    p = strstr(resp, "<hostname>");
    e = p ? strstr(p, "</hostname>") : NULL;
    if (p && e && (size_t)(e - p - 10) < sizeof(r->hostname)) {
        memcpy(r->hostname, p + 10, (size_t)(e - p - 10));
        r->hostname[e - p - 10] = '\0';
    }
    return r->http_status == 200 ? 0 : -4;
}
