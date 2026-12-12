/* Compatibility with the current pspsdk (pspdev 2026-12). Upstream builds against an older SDK
 * (intraFont 0.31) that still declared these symbols; nothing here changes the generated code. */
#ifndef PSP_SDK_COMPAT_H
#define PSP_SDK_COMPAT_H
#include <pspkerneltypes.h>
/* Removed from the psputility_netconf.h enum; firmware value 3 = connect to the last used AP. */
#ifndef PSP_NETCONF_ACTION_CONNECTAP_LASTUSED
#define PSP_NETCONF_ACTION_CONNECTAP_LASTUSED 3
#endif
/* No prototype in the current SDK; the user stub is declared in src/avc_imports.S. */
SceUID sceKernelGetModuleId(void);
#endif
