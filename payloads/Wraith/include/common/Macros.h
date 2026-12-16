#ifndef WRAITH_MACROS_H
#define WRAITH_MACROS_H

#ifdef DEBUG
#include <stdio.h>
#endif

#ifdef _WIN64
#define PPEB_PTR __readgsqword( 0x60 )
#else
#define PPEB_PTR __readfsdword( 0x30 )
#endif

#define NT_SUCCESS(Status)              ( ( ( NTSTATUS ) ( Status ) ) >= 0 )
#define NtCurrentProcess()              ( ( HANDLE ) ( LONG_PTR ) - 1 )
#define NtCurrentThread()               ( ( HANDLE ) ( LONG_PTR ) - 2 )
#define NtGetLastError()                Instance->Teb->LastErrorValue
#define NtSetLastError(x)               Instance->Teb->LastErrorValue = x

#define DLLEXPORT                       __declspec( dllexport )

#define DATA_FREE( d, l ) \
    if ( d ) { \
        MemSet( d, 0, l ); \
        Instance->Win32.LocalFree( d ); \
        d = NULL; \
    }

#define SEC_DATA        __attribute__( ( section( ".data" ) ) )
#define U_PTR( x )      ( ( UINT_PTR ) x )
#define C_PTR( x )      ( ( LPVOID ) x )
#define B_PTR( x )      ( ( PBYTE ) ( x ) )
#define DREF_32( x )    *( DWORD* )    ( x )

// DEBUG
#ifdef DEBUG
#define PRINTF( f, ... )                { printf( "[DEBUG::%s::%d] " f, __FUNCTION__, __LINE__, ##__VA_ARGS__ ); }
#define PUTS( s )                       { printf( "[DEBUG::%s::%d] %s\n", __FUNCTION__, __LINE__, s ); }
#else
#define PRINTF( f, ... )                { ; }
#define PUTS( s )                       { ; }
#endif

#endif
