/* Compatibility with the current pspsdk (pspdev 2026-12). Upstream builds against an older SDK
 * (intraFont 0.31) that still declared these symbols. */
#ifndef PSP_SDK_COMPAT_H
#define PSP_SDK_COMPAT_H
#include <pspkerneltypes.h>
#include <pspmodulemgr.h>
/* Removed from the psputility_netconf.h enum; firmware value 3 = connect to the last used AP. */
#ifndef PSP_NETCONF_ACTION_CONNECTAP_LASTUSED
#define PSP_NETCONF_ACTION_CONNECTAP_LASTUSED 3
#endif
/* The current SDK has no user stub for sceKernelGetModuleId. A hand-written one splits the
 * ModuleMgrForUser stubs, and psp-fixup-imports then leaves imports unlinked on hardware
 * (calls return 0x8002013A). Look the module up by an address inside it instead. */
static inline SceUID sceKernelGetModuleId(void)
{
    return sceKernelGetModuleIdByAddress((const void *)sceKernelGetModuleId);
}
#endif
