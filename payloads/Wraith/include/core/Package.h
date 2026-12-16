#ifndef WRAITH_PACKAGE_H
#define WRAITH_PACKAGE_H

#include <core/Command.h>

#define DEMON_MAX_REQUEST_LENGTH 0x300000 // 3 MiB

typedef struct _PACKAGE {
    UINT32  RequestID;
    UINT32  CommandID;
    PVOID   Buffer;
    SIZE_T  Length;
    BOOL    Encrypt;
    BOOL    Destroy; /* destroy this package after Transmit */
    BOOL    Included;

    struct  _PACKAGE* Next;
} PACKAGE, *PPACKAGE;

/* Package generator */
PPACKAGE PackageCreate( UINT32 CommandID );
PPACKAGE PackageCreateWithMetaData( UINT32 CommandID );
PPACKAGE PackageCreateWithRequestID( UINT32 CommandID, UINT32 RequestID );

VOID PackageAddInt32( PPACKAGE package, UINT32 iData );
VOID PackageAddInt64( PPACKAGE Package, UINT64 dataInt );
VOID PackageAddBytes( PPACKAGE package, PBYTE data, SIZE_T dataSize );
VOID PackageAddString( PPACKAGE package, PCHAR data );
VOID PackageAddWString( PPACKAGE package, PWCHAR data );
VOID PackageAddPad( PPACKAGE package, PCHAR data, SIZE_T dataSize );

VOID PackageDestroy( PPACKAGE package );

/* transmit the package right away */
BOOL PackageTransmitNow( PPACKAGE Package, PVOID* Response, PSIZE_T Size );

/* queue the package. gets sent with the next PackageTransmitAll */
VOID PackageTransmit( PPACKAGE Package );

/* transmit all queued packages in a single request */
BOOL PackageTransmitAll( PVOID* Response, PSIZE_T Size );

#endif
