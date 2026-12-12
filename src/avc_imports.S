#include "pspimport.s"
IMPORT_START "sceMpegbase",0x00090000
IMPORT_FUNC "sceMpegbase",0x91929A21,sceMpegBaseCscAvc
IMPORT_FUNC "sceMpeg",0x11F95CF1,sceMpegGetAvcNalAu

/* Current pspsdk no longer ships a user stub for sceKernelGetModuleId. No IMPORT_START here:
 * __stub_module_ModuleMgrForUser already comes from the SDK stub (sceKernelGetModuleIdList). */
IMPORT_FUNC "ModuleMgrForUser",0xF0A26395,sceKernelGetModuleId
