# Túnel WireGuard embutido (D7, fase 2)

O PSP não roda Tailscale. Este módulo põe um cliente WireGuard dentro do próprio app: o lwIP
carrega o tráfego de dentro do túnel, e o UDP de fora (até o gateway na Oracle) sai pelo
sceNetInet do firmware. Do gateway em diante, o caminho é Tailscale até a 3090.

```
app → lwip_socket/connect/send ─► lwIP ─► wireguardif (cifra) ─► sceNetInet UDP ─► gateway Oracle
                                                                                   └─► Tailscale ─► Sunshine
```

## Dependências (clonar ao lado de `tunnel/`)

| Projeto | Versão | Licença |
|---|---|---|
| lwIP | tag `STABLE-2_2_1_RELEASE` | BSD-3 |
| wireguard-lwip (smartalock) | commit `cfba916` | BSD-3 |

No wireguard-lwip rodar `python3 tunnel/tools/external_transport.py wireguard-lwip/src/wireguardif.c`
antes de compilar. O script troca o UDP do lwIP por `wireguardif_transport_send()` e acrescenta
`wireguardif_shutdown()`, tudo atrás de `WIREGUARDIF_EXTERNAL_TRANSPORT`.

## Build e teste

```
make -f Makefile.posix LWIPROOT=../lwip WGDIR=../wireguard-lwip test      # leitor de .conf
make -f Makefile.posix LWIPROOT=../lwip WGDIR=../wireguard-lwip harness   # pilha inteira no Linux
sudo ./harness /etc/wireguard/clients/psp.conf 127.0.0.1:51820            # na Oracle
make -f Makefile.psp   LWIPROOT=../lwip WGDIR=../wireguard-lwip           # EBOOT de teste (pspdev)
```

O EBOOT de teste lê `tunnel.conf` (formato wg-quick) da própria pasta, conecta na conexão
de rede nº 1 do PSP e faz `GET /serverinfo` no primeiro AllowedIPs. Grava `tunnel-test.log`.

## Resultado em 12/12/2026

- Harness na Oracle: handshake 1,0 s; `serverinfo` HTTP 200 do host em 40 ms.
- EBOOT do PSP: compila limpo (299 KB). **Não testado no aparelho.**

## Pendências conhecidas

- **Aleatório do PSP é provisório** (SHA-1 sobre relógios): previsível. Trocar pela KIRK
  (comando 0x0E) via helper em modo kernel antes de uso real.
- O relógio do PSP precisa estar certo: o gateway recusa handshake com tai64n menor que o
  último visto para essa chave.
- Handshake leva ~1 s porque a primeira iniciação espera o timer do wireguardif (400 ms) e
  o keepalive. Dá para disparar na hora no `wgt_start`.
- Ligar no cliente Moonlight: shim que manda para lwIP os sockets cujo destino está no
  AllowedIPs, e para o sceNetInet o resto (descoberta na LAN, UPnP).
