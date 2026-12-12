/* sys_arch do lwIP no PSP. Semáforo do kernel para sem/mutex, mailbox em anel com dois
 * semáforos (vazio/cheio) e um mutex, threads de usuário. Proteção global recursiva. */
#include "lwip/sys.h"
#include "lwip/err.h"
#include "lwip/mem.h"

#include <pspkernel.h>
#include <pspthreadman.h>
#include <string.h>

#define SCE_WAIT_TIMEOUT ((int)0x800201a8)
#define LWIP_PSP_THREAD_PRIO 0x18 /* acima do app (0x20): a pilha não pode passar fome */

struct sys_mbox_s {
    void **msgs;
    int size, head, count;
    SceUID lock, not_empty, not_full;
};

static SceUID prot_sema = -1;
static volatile SceUID prot_owner = -1;
static volatile int prot_depth;

void sys_init(void)
{
    if (prot_sema < 0)
        prot_sema = sceKernelCreateSema("lwip_prot", 0, 1, 1, NULL);
}

u32_t sys_now(void)
{
    return (u32_t)(sceKernelGetSystemTimeWide() / 1000);
}

sys_prot_t sys_arch_protect(void)
{
    SceUID me = sceKernelGetThreadId();
    if (prot_owner != me) {
        sceKernelWaitSema(prot_sema, 1, NULL);
        prot_owner = me;
    }
    return prot_depth++;
}

void sys_arch_unprotect(sys_prot_t pval)
{
    prot_depth = pval;
    if (pval == 0) {
        prot_owner = -1;
        sceKernelSignalSema(prot_sema, 1);
    }
}

/* Espera com timeout em ms (0 = para sempre). Devolve ms gastos ou SYS_ARCH_TIMEOUT. */
static u32_t wait_sema(SceUID id, u32_t timeout_ms)
{
    u32_t start = sys_now();
    if (timeout_ms == 0) {
        sceKernelWaitSema(id, 1, NULL);
    } else {
        SceUInt us = timeout_ms * 1000;
        if (sceKernelWaitSema(id, 1, &us) == SCE_WAIT_TIMEOUT)
            return SYS_ARCH_TIMEOUT;
    }
    return sys_now() - start;
}

err_t sys_sem_new(sys_sem_t *sem, u8_t count)
{
    *sem = sceKernelCreateSema("lwip_sem", 0, count, 0x7fff, NULL);
    return *sem >= 0 ? ERR_OK : ERR_MEM;
}

void sys_sem_free(sys_sem_t *sem) { sceKernelDeleteSema(*sem); *sem = -1; }
void sys_sem_signal(sys_sem_t *sem) { sceKernelSignalSema(*sem, 1); }
u32_t sys_arch_sem_wait(sys_sem_t *sem, u32_t timeout) { return wait_sema(*sem, timeout); }

err_t sys_mutex_new(sys_mutex_t *m)
{
    *m = sceKernelCreateSema("lwip_mtx", 0, 1, 1, NULL);
    return *m >= 0 ? ERR_OK : ERR_MEM;
}

void sys_mutex_free(sys_mutex_t *m) { sceKernelDeleteSema(*m); *m = -1; }
void sys_mutex_lock(sys_mutex_t *m) { sceKernelWaitSema(*m, 1, NULL); }
void sys_mutex_unlock(sys_mutex_t *m) { sceKernelSignalSema(*m, 1); }

err_t sys_mbox_new(sys_mbox_t *mbox, int size)
{
    struct sys_mbox_s *b = mem_calloc(1, sizeof(*b));
    if (!b)
        return ERR_MEM;
    b->size = size > 0 ? size : 16;
    b->msgs = mem_calloc((mem_size_t)b->size, sizeof(void *));
    b->lock = sceKernelCreateSema("lwip_mbl", 0, 1, 1, NULL);
    b->not_empty = sceKernelCreateSema("lwip_mbe", 0, 0, b->size, NULL);
    b->not_full = sceKernelCreateSema("lwip_mbf", 0, b->size, b->size, NULL);
    if (!b->msgs || b->lock < 0 || b->not_empty < 0 || b->not_full < 0) {
        *mbox = b;
        sys_mbox_free(mbox);
        return ERR_MEM;
    }
    *mbox = b;
    return ERR_OK;
}

void sys_mbox_free(sys_mbox_t *mbox)
{
    struct sys_mbox_s *b = *mbox;
    if (!b)
        return;
    if (b->lock >= 0) sceKernelDeleteSema(b->lock);
    if (b->not_empty >= 0) sceKernelDeleteSema(b->not_empty);
    if (b->not_full >= 0) sceKernelDeleteSema(b->not_full);
    if (b->msgs) mem_free(b->msgs);
    mem_free(b);
    *mbox = NULL;
}

static void push(struct sys_mbox_s *b, void *msg)
{
    sceKernelWaitSema(b->lock, 1, NULL);
    b->msgs[(b->head + b->count) % b->size] = msg;
    b->count++;
    sceKernelSignalSema(b->lock, 1);
    sceKernelSignalSema(b->not_empty, 1);
}

static void *pop(struct sys_mbox_s *b)
{
    void *msg;
    sceKernelWaitSema(b->lock, 1, NULL);
    msg = b->msgs[b->head];
    b->head = (b->head + 1) % b->size;
    b->count--;
    sceKernelSignalSema(b->lock, 1);
    sceKernelSignalSema(b->not_full, 1);
    return msg;
}

void sys_mbox_post(sys_mbox_t *mbox, void *msg)
{
    sceKernelWaitSema((*mbox)->not_full, 1, NULL);
    push(*mbox, msg);
}

err_t sys_mbox_trypost(sys_mbox_t *mbox, void *msg)
{
    if (sceKernelPollSema((*mbox)->not_full, 1) < 0)
        return ERR_MEM;
    push(*mbox, msg);
    return ERR_OK;
}

err_t sys_mbox_trypost_fromisr(sys_mbox_t *mbox, void *msg)
{
    return sys_mbox_trypost(mbox, msg);
}

u32_t sys_arch_mbox_fetch(sys_mbox_t *mbox, void **msg, u32_t timeout)
{
    u32_t waited = wait_sema((*mbox)->not_empty, timeout);
    void *m;
    if (waited == SYS_ARCH_TIMEOUT)
        return SYS_ARCH_TIMEOUT;
    m = pop(*mbox);
    if (msg)
        *msg = m;
    return waited;
}

u32_t sys_arch_mbox_tryfetch(sys_mbox_t *mbox, void **msg)
{
    void *m;
    if (sceKernelPollSema((*mbox)->not_empty, 1) < 0)
        return SYS_MBOX_EMPTY;
    m = pop(*mbox);
    if (msg)
        *msg = m;
    return 0;
}

struct thread_start {
    lwip_thread_fn fn;
    void *arg;
};

/* O kernel copia argp para a pilha da thread nova: basta passar a struct por valor. */
static int thread_entry(SceSize args, void *argp)
{
    struct thread_start *ts = (struct thread_start *)argp;
    (void)args;
    ts->fn(ts->arg);
    sceKernelExitDeleteThread(0);
    return 0;
}

sys_thread_t sys_thread_new(const char *name, lwip_thread_fn fn, void *arg, int stacksize, int prio)
{
    struct thread_start ts = { fn, arg };
    SceUID id;
    (void)prio;
    id = sceKernelCreateThread(name, thread_entry, LWIP_PSP_THREAD_PRIO,
                               stacksize > 0 ? stacksize : 8192, PSP_THREAD_ATTR_USER, NULL);
    if (id >= 0)
        sceKernelStartThread(id, sizeof(ts), &ts);
    return id;
}
