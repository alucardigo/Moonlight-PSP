#ifndef TUNNEL_STARTUP_H
#define TUNNEL_STARTUP_H

#include <stddef.h>

/* Chamar depois do Wi-Fi conectado. 1 = túnel no ar, 0 = sem tunnel.conf (nada muda),
 * -1 = falhou (status explica; o cliente segue sem túnel). */
int tunnel_startup(char *status, size_t status_len);

#endif
