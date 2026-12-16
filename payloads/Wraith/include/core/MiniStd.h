#ifndef WRAITH_MINISTD_H
#define WRAITH_MINISTD_H

#include <windows.h>

#define MemCopy( d, s, l )  __builtin_memcpy( ( PVOID ) ( d ), ( PVOID ) ( s ), ( l ) )
#define MemSet( p, c, l )  __stosb( ( PBYTE ) ( p ), ( c ), ( l ) )
#define MemZero( p, l )   __stosb( ( PBYTE ) ( p ), 0, ( l ) )

SIZE_T  StringLengthA( LPCSTR String );
SIZE_T  StringLengthW( LPCWSTR String );
UINT64  GetSystemFileTime( );
ULONG   RandomNumber32( );
BYTE    HideChar( BYTE C );

#endif
