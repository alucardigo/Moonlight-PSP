/* EBOOT de teste do túnel no PSP, sem o Moonlight: conecta no Wi-Fi (conexão nº 1 das
 * Configurações de rede), sobe o WireGuard até o gateway e faz GET /serverinfo na 3090.
 * Lê tunnel.conf da pasta do EBOOT e grava tudo também em tunnel-test.log. */
#include "wg_tunnel.h"
#include "wgt_probe.h"

#include <pspkernel.h>
#include <pspdebug.h>
#include <pspctrl.h>
#include <psputility.h>
#include <pspnet.h>
#include <pspnet_inet.h>
#include <pspnet_apctl.h>
#include <psprtc.h>
#include <pspwlan.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

PSP_MODULE_INFO("PSPPortal Tunnel Test", 0, 1, 0);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER);
PSP_HEAP_SIZE_KB(12 * 1024); /* igual ao cliente */

static FILE *logf;

static void say(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    pspDebugScreenPrintf("%s", line);
    if (logf) {
        fputs(line, logf);
        fflush(logf);
    }
}

static int exit_cb(int a, int b, void *c)
{
    sceKernelExitGame();
    return 0;
}

static int cb_thread(SceSize args, void *argp)
{
    int id = sceKernelCreateCallback("exit", exit_cb, NULL);
    sceKernelRegisterExitCallback(id);
    sceKernelSleepThreadCB();
    return 0;
}

/* Loga o retorno e falha se negativo, salvo o código de "já iniciado" (0 = nenhum). */
static int step(const char *name, int ret, int already)
{
    say("  %s = 0x%08X\n", name, (unsigned)ret);
    return (ret < 0 && ret != already) ? ret : 0;
}

/* Mesma sequência e parâmetros do wifi_connect() do cliente, que funciona no PSP real. */
static int wifi_up(void)
{
    int state = 0, rc;
    u64 t0, now;
    say("  chave WLAN = %d (0 = desligada)\n", sceWlanGetSwitchState());
    if ((rc = step("LoadNetModule COMMON", sceUtilityLoadNetModule(PSP_NET_MODULE_COMMON), (int)0x80110F01)) ||
        (rc = step("LoadNetModule INET", sceUtilityLoadNetModule(PSP_NET_MODULE_INET), (int)0x80110F01)) ||
        (rc = step("sceNetInit", sceNetInit(512 * 1024, 42, 4096, 42, 4096), (int)0x80410201)) ||
        (rc = step("sceNetInetInit", sceNetInetInit(), (int)0x80410701)) ||
        (rc = step("sceNetApctlInit", sceNetApctlInit(0x2000, 42), (int)0x80410B01)) ||
        (rc = step("sceNetApctlConnect(1)", sceNetApctlConnect(1), 0)))
        return rc;
    sceRtcGetCurrentTick(&t0);
    do {
        sceNetApctlGetState(&state);
        if (state == PSP_NET_APCTL_STATE_GOT_IP)
            return 0;
        sceKernelDelayThread(100 * 1000);
        sceRtcGetCurrentTick(&now);
    } while (now - t0 < 30ULL * 1000 * 1000);
    say("  sem IP em 30 s (estado apctl = %d)\n", state);
    return -3;
}

static char *read_all(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    long n;
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    rewind(f);
    buf = malloc((size_t)n + 1);
    if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n)
        buf[n] = '\0';
    else {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    return buf;
}

static void dir_of(const char *argv0, char *out, size_t cap)
{
    const char *slash = strrchr(argv0, '/');
    size_t n = slash ? (size_t)(slash - argv0 + 1) : 0;
    if (n >= cap)
        n = 0;
    memcpy(out, argv0, n);
    out[n] = '\0';
}

static int run(const char *dir)
{
    char path[256], err[128];
    struct wgt_config cfg;
    struct wgt_probe_result r;
    char *text;
    u64 t0, now;
    int rc;

    snprintf(path, sizeof(path), "%stunnel.conf", dir);
    text = read_all(path);
    if (!text) {
        say("Nao achei %s\n", path);
        return -1;
    }
    rc = wgt_parse_conf(text, &cfg, err, sizeof(err));
    free(text);
    if (rc) {
        say("tunnel.conf: %s\n", err);
        return -1;
    }

    say("Conectando no Wi-Fi (conexao 1)...\n");
    rc = wifi_up();
    if (rc) {
        say("Wi-Fi falhou (%d)\n", rc);
        return -1;
    }
    say("Wi-Fi ok. Subindo o tunel...\n");

    sceRtcGetCurrentTick(&t0);
    if (wgt_start(&cfg) != 0) {
        say("wgt_start falhou\n");
        return -1;
    }
    do {
        if (wgt_is_up())
            break;
        sceKernelDelayThread(20 * 1000);
        sceRtcGetCurrentTick(&now);
    } while (now - t0 < 15ULL * 1000 * 1000);
    sceRtcGetCurrentTick(&now);
    if (!wgt_is_up()) {
        say("Handshake nao terminou em 15 s.\nConfira a hora do PSP (precisa estar certa).\n");
        return -1;
    }
    say("Handshake: %u ms\n", (unsigned)((now - t0) / 1000));

    rc = wgt_probe_serverinfo(cfg.allowed_ip, 47989, &r);
    say("serverinfo: rc=%d HTTP %d, %d bytes, %u ms\nHost: %s\n",
        rc, r.http_status, r.bytes, (unsigned)r.elapsed_ms, r.hostname);
    wgt_stop();
    return rc;
}

int main(int argc, char **argv)
{
    char dir[200], path[256];
    SceCtrlData pad;
    int th = sceKernelCreateThread("cb", cb_thread, 0x11, 0xFA0, 0, NULL);
    if (th >= 0)
        sceKernelStartThread(th, 0, NULL);

    pspDebugScreenInit();
    dir_of(argc > 0 ? argv[0] : "", dir, sizeof(dir));
    snprintf(path, sizeof(path), "%stunnel-test.log", dir);
    logf = fopen(path, "w");

    say("PSP Portal - teste do tunel WireGuard\n\n");
    say(run(dir) == 0 ? "\nRESULTADO: OK\n" : "\nRESULTADO: FALHOU\n");
    say("\nAperte X para sair.\n");
    if (logf)
        fclose(logf);
    logf = NULL;

    sceCtrlSetSamplingCycle(0);
    do {
        sceCtrlReadBufferPositive(&pad, 1);
        sceKernelDelayThread(50 * 1000);
    } while (!(pad.Buttons & PSP_CTRL_CROSS));
    sceKernelExitGame();
    return 0;
}
