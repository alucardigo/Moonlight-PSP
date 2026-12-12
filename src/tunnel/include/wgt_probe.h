#ifndef WGT_PROBE_H
#define WGT_PROBE_H

#include <stdint.h>

struct wgt_probe_result {
    int http_status;
    int bytes;
    uint32_t elapsed_ms;
    char hostname[64];
};

/* host em ordem de host. 0 = HTTP 200; <0 = falhou (resultado parcial em r). */
int wgt_probe_serverinfo(uint32_t host, uint16_t port, struct wgt_probe_result *r);

#endif
