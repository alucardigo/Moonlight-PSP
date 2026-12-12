/* Testes do leitor de .conf. Roda em qualquer host: cc -Iinclude src/wgt_conf.c test/test_conf.c */
#include "wg_tunnel.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond) do { if (!(cond)) { printf("FALHOU %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

#define KEY_A "YA0000000000000000000000000000000000000000A="
#define KEY_B "YB0000000000000000000000000000000000000000B="

static const char *GOOD =
    "# config gerada pelo gateway\r\n"
    "[Interface]\r\n"
    "PrivateKey = " KEY_A "\r\n"
    "Address = 10.9.9.4/32\r\n"
    "MTU = 1280\r\n"
    "\r\n"
    "[Peer]\r\n"
    "PublicKey = " KEY_B "\r\n"
    "Endpoint = 203.0.113.7:51820\r\n"
    "AllowedIPs = 100.64.0.10/32, 10.0.0.0/8\r\n"
    "PersistentKeepalive = 25\r\n";

static int parse(const char *text, struct wgt_config *c, char *err)
{
    return wgt_parse_conf(text, c, err, 128);
}

int main(void)
{
    struct wgt_config c;
    char err[128];

    CHECK(parse(GOOD, &c, err) == 0);
    CHECK(!strcmp(c.private_key, KEY_A));
    CHECK(!strcmp(c.peer_public_key, KEY_B));
    CHECK(c.address == 0x0A090904u && c.address_prefix == 32);
    CHECK(c.allowed_ip == 0x6440000Au && c.allowed_prefix == 32); /* só a primeira rede */
    CHECK(c.endpoint_ip == 0xCB007107u && c.endpoint_port == 51820);
    CHECK(c.mtu == 1280 && c.keepalive == 25);

    /* finais de linha Unix também valem */
    CHECK(parse("[Interface]\nPrivateKey=" KEY_A "\nAddress=10.9.9.4\n[Peer]\nPublicKey=" KEY_B
                "\nEndpoint=1.2.3.4:1\nAllowedIPs=0.0.0.0/0\n", &c, err) == 0);
    CHECK(c.address_prefix == 32 && c.allowed_prefix == 0 && c.mtu == 0);

    /* recusas com mensagem */
    CHECK(parse("[Interface]\nPrivateKey=curta\n", &c, err) == -1 && strstr(err, "PrivateKey"));
    CHECK(parse("[Interface]\nPrivateKey=" KEY_A "\nAddress=10.9.9.4/32\n[Peer]\nPublicKey=" KEY_B
                "\nEndpoint=gw.exemplo.com:51820\nAllowedIPs=0.0.0.0/0\n", &c, err) == -1 && strstr(err, "IPv4"));
    CHECK(parse("[Interface]\nPrivateKey=" KEY_A "\nAddress=10.9.9.4/32\n[Peer]\nPresharedKey=" KEY_B "\n",
                &c, err) == -1 && strstr(err, "PresharedKey"));
    CHECK(parse("[Interface]\nPrivateKey=" KEY_A "\nAddress=10.9.9.4/32\n", &c, err) == -1 && strstr(err, "[Peer]"));
    CHECK(parse("[Interface]\nPrivateKey=" KEY_A "\nAddress=10.9.9.4/33\n", &c, err) == -1 && strstr(err, "Address"));
    CHECK(parse("[Interface]\nMTU=9000\n", &c, err) == -1 && strstr(err, "MTU"));
    CHECK(parse("PrivateKey=" KEY_A "\n", &c, err) == -1 && strstr(err, "fora de"));
    CHECK(parse("[Interface]\n[Peer]\n[Peer]\n", &c, err) == -1 && strstr(err, "um [Peer]"));

    if (failures) {
        printf("%d falha(s)\n", failures);
        return 1;
    }
    printf("test_conf: ok\n");
    return 0;
}
