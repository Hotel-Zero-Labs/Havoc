#ifndef WRAITH_TRANSPORT_H
#define WRAITH_TRANSPORT_H

#include <core/Package.h>

BOOL TransportInit( );
BOOL TransportSend( PVOID Data, SIZE_T Size, PVOID* RecvData, PSIZE_T RecvSize );

#endif
