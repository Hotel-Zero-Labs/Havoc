#ifndef WRAITH_DEFINES_H
#define WRAITH_DEFINES_H

#include <windows.h>

/* the wraith speaks the same wire protocol as the demon.
 * the magic value and the register/tasking command ids are
 * identical which means the teamserver treats it like a demon
 * session. everything the wraith does not implement is skipped
 * on both ends. */
#define DEMON_MAGIC_VALUE              0xDEADBEEF

#define PROCESS_ARCH_UNKNOWN           0
#define PROCESS_ARCH_X86               1
#define PROCESS_ARCH_X64               2
#define PROCESS_ARCH_IA64              3

#if _WIN64
#define PROCESS_AGENT_ARCH             PROCESS_ARCH_X64
#else
#define PROCESS_AGENT_ARCH             PROCESS_ARCH_X86
#endif

/* module hashes */
#define H_MODULE_NTDLL                 0x70e61753
#define H_MODULE_KERNEL32               0xadd31df0
#define H_MODULE_ADVAPI32               0x941cbee6
#define H_MODULE_IPHLPAPI               0xf150aee
#define H_MODULE_WINHTTP               0xfb57807c

/* ntdll */
#define H_FUNC_LDRLOADDLL              0x9e456a43
#define H_FUNC_LDRGETPROCEDUREADDRESS  0xfce76bb6
#define H_FUNC_RTLALLOCATEHEAP         0x3be94c5a
#define H_FUNC_RTLFREEHEAP             0x73a9e4d7
#define H_FUNC_RTLRANDOMEX             0x7f1224f5
#define H_FUNC_RTLGETVERSION           0xdde5cdd
#define H_FUNC_RTLEXITUSERTHREAD       0x2f6db5e8
#define H_FUNC_RTLEXITUSERPROCESS      0x57c72f
#define H_FUNC_NTQUERYINFORMATIONPROCESS 0x8cdc5dc2

/* kernel32 */
#define H_FUNC_LOCALALLOC              0x72073b5b
#define H_FUNC_VIRTUALPROTECT          0xe857500d
#define H_FUNC_LOCALREALLOC            0x1c44e892
#define H_FUNC_LOCALFREE               0x32030e92
#define H_FUNC_GETCOMPUTERNAMEEXA      0xec725c53
#define H_FUNC_CREATETHREAD            0x98baab11
#define H_FUNC_CLOSEHANDLE             0xfdb928e7
#define H_FUNC_SLEEP                   0xe07cd7e
#define H_FUNC_WAITFORSINGLEOBJECTEX   0x512e1b97
#define H_FUNC_GETLOCALTIME             0x71842fbf
#define H_FUNC_GETSYSTEMTIMEASFILETIME 0x7a14b61c

/* advapi32 */
#define H_FUNC_GETUSERNAMEA            0xfca17e46
#define H_FUNC_OPENPROCESSTOKEN        0xd9f566f7
#define H_FUNC_GETTOKENINFORMATION     0x10357d2c

/* iphlpapi */
#define H_FUNC_GETADAPTERSINFO         0x37cada45

/* winhttp */
#define H_FUNC_WINHTTPOPEN             0x613eace5
#define H_FUNC_WINHTTPCONNECT          0x81e0c81d
#define H_FUNC_WINHTTPOPENREQUEST      0xb06d900e
#define H_FUNC_WINHTTPSETOPTION        0x5b6ad378
#define H_FUNC_WINHTTPADDREQUESTHEADERS 0xa2c0b0e1
#define H_FUNC_WINHTTPSENDREQUEST      0x7739d0e6
#define H_FUNC_WINHTTPRECEIVERESPONSE  0xae351ae5
#define H_FUNC_WINHTTPREADDATA        0x75064b89
#define H_FUNC_WINHTTPQUERYHEADERS     0xcc1a89c5
#define H_FUNC_WINHTTPCLOSEHANDLE      0xa7355f15

#endif
