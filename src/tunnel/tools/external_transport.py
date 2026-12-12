"""Aplica ao wireguard-lwip o modo WIREGUARDIF_EXTERNAL_TRANSPORT.

No PSP o UDP externo (até o gateway) sai pelo sceNetInet do firmware, não pelo lwIP: o lwIP
só carrega o tráfego de dentro do túnel. Com a macro ligada, o wireguardif não cria udp_pcb;
envia por wireguardif_transport_send() e recebe quando a plataforma chama
wireguardif_network_rx(). Sem a macro, o arquivo compila igual ao original.

Uso: python3 external_transport.py <caminho>/wireguardif.c   (gera o .patch com git diff)
"""
import sys

path = sys.argv[1]
src = open(path, encoding="utf-8").read()

EDITS = [
    (
        "static err_t wireguardif_peer_output(struct netif *netif, struct pbuf *q, struct wireguard_peer *peer) {",
        "#if WIREGUARDIF_EXTERNAL_TRANSPORT\n"
        "// Provided by the platform: send one encrypted datagram over the host's own UDP socket.\n"
        "err_t wireguardif_transport_send(struct pbuf *q, const ip_addr_t *ip, u16_t port);\n"
        "#endif\n\n"
        "static err_t wireguardif_peer_output(struct netif *netif, struct pbuf *q, struct wireguard_peer *peer) {",
    ),
    (
        "\treturn udp_sendto(device->udp_pcb, q, &peer->ip, peer->port);\n",
        "#if WIREGUARDIF_EXTERNAL_TRANSPORT\n"
        "\tLWIP_UNUSED_ARG(device);\n"
        "\treturn wireguardif_transport_send(q, &peer->ip, peer->port);\n"
        "#else\n"
        "\treturn udp_sendto(device->udp_pcb, q, &peer->ip, peer->port);\n"
        "#endif\n",
    ),
    (
        "\treturn udp_sendto(device->udp_pcb, q, ipaddr, port);\n",
        "#if WIREGUARDIF_EXTERNAL_TRANSPORT\n"
        "\tLWIP_UNUSED_ARG(device);\n"
        "\treturn wireguardif_transport_send(q, ipaddr, port);\n"
        "#else\n"
        "\treturn udp_sendto(device->udp_pcb, q, ipaddr, port);\n"
        "#endif\n",
    ),
    (
        "\t\t\tudp = udp_new();\n",
        "#if WIREGUARDIF_EXTERNAL_TRANSPORT\n"
        "\t\t\tudp = NULL; // no lwIP socket: the platform owns the outer UDP transport\n"
        "\t\t\tif (1) {\n"
        "\t\t\t\tresult = ERR_OK;\n"
        "#else\n"
        "\t\t\tudp = udp_new();\n",
    ),
    (
        "\t\t\t\tresult = udp_bind(udp, IP_ADDR_ANY, init_data->listen_port); // Note this listens on all interfaces! Really just want the passed netif\n",
        "\t\t\t\tresult = udp_bind(udp, IP_ADDR_ANY, init_data->listen_port); // Note this listens on all interfaces! Really just want the passed netif\n"
        "#endif\n",
    ),
    (
        "\t\t\t\t\t\tif (init_data->bind_netif) {\n\t\t\t\t\t\t\tudp_bind_netif(udp, init_data->bind_netif);\n\t\t\t\t\t\t}\n",
        "#if !WIREGUARDIF_EXTERNAL_TRANSPORT\n"
        "\t\t\t\t\t\tif (init_data->bind_netif) {\n\t\t\t\t\t\t\tudp_bind_netif(udp, init_data->bind_netif);\n\t\t\t\t\t\t}\n"
        "#endif\n",
    ),
    (
        "\t\t\t\t\t\t\tudp_recv(udp, wireguardif_network_rx, device);\n",
        "#if !WIREGUARDIF_EXTERNAL_TRANSPORT\n"
        "\t\t\t\t\t\t\tudp_recv(udp, wireguardif_network_rx, device);\n"
        "#endif\n",
    ),
]

for old, new in EDITS:
    if src.count(old) != 1:
        sys.exit(f"trecho não encontrado exatamente 1 vez: {old[:60]!r}")
    src = src.replace(old, new)

# O original não tem como desligar: o timer periódico seguiria apontando para o device.
src += (
    "\n// Stops the periodic timer and frees the device created by wireguardif_init().\n"
    "// Call after netif_remove(), with the tcpip core locked.\n"
    "void wireguardif_shutdown(struct netif *netif) {\n"
    "\tstruct wireguard_device *device = (struct wireguard_device *)netif->state;\n"
    "\tif (!device) return;\n"
    "\tsys_untimeout(wireguardif_tmr, device);\n"
    "\tif (device->udp_pcb) udp_remove(device->udp_pcb);\n"
    "\tnetif->state = NULL;\n"
    "\tmem_free(device);\n"
    "}\n"
)
hdr_path = path.replace("wireguardif.c", "wireguardif.h")
hdr = open(hdr_path, encoding="utf-8").read()
anchor = "err_t wireguardif_init(struct netif *netif);\n"
if hdr.count(anchor) != 1:
    sys.exit("âncora do header não encontrada")
hdr = hdr.replace(anchor, anchor + "\n// Stop the timer and free the device (after netif_remove, core locked)\n"
                  "void wireguardif_shutdown(struct netif *netif);\n")
open(hdr_path, "w", encoding="utf-8", newline="").write(hdr)

# udp_remove(NULL) nos caminhos de erro: proteger, sem tocar na lógica original.
src = src.replace("udp_remove(udp);", "if (udp) udp_remove(udp);")

open(path, "w", encoding="utf-8", newline="").write(src)
print("ok")
