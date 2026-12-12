/* Tipos do sys_arch do lwIP sobre o kernel do PSP (semáforos e threads do ThreadManForUser). */
#ifndef LWIP_ARCH_SYS_ARCH_H
#define LWIP_ARCH_SYS_ARCH_H

#include <pspkerneltypes.h>

#define SYS_MBOX_NULL NULL
#define SYS_SEM_NULL  (-1)

typedef SceUID sys_sem_t;
typedef SceUID sys_mutex_t;
typedef SceUID sys_thread_t;
typedef struct sys_mbox_s *sys_mbox_t;

#define sys_sem_valid(s)          (*(s) >= 0)
#define sys_sem_set_invalid(s)    (*(s) = -1)
#define sys_mutex_valid(m)        (*(m) >= 0)
#define sys_mutex_set_invalid(m)  (*(m) = -1)
#define sys_mbox_valid(m)         (*(m) != NULL)
#define sys_mbox_set_invalid(m)   (*(m) = NULL)

typedef int sys_prot_t;

#endif
