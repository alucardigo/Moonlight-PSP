/* lwIP no PSP (Allegrex, MIPS little-endian, newlib do pspdev). */
#ifndef LWIP_ARCH_CC_H
#define LWIP_ARCH_CC_H

#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>

#ifndef BYTE_ORDER
#define BYTE_ORDER LITTLE_ENDIAN /* newlib costuma já definir */
#endif
#define LWIP_TIMEVAL_PRIVATE 0      /* newlib já define struct timeval */
#define LWIP_ERRNO_STDINCLUDE 1
#define LWIP_NO_CTYPE_H 0

#include <stdint.h>
uint32_t wgt_psp_rand32(void);
#define LWIP_RAND() wgt_psp_rand32()

#define LWIP_PLATFORM_DIAG(x) do { printf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { printf("lwIP assert: %s (%s:%d)\n", x, __FILE__, __LINE__); abort(); } while (0)

#endif
