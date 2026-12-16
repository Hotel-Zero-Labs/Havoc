#ifndef WRAITH_PARSER_H
#define WRAITH_PARSER_H

#include <windows.h>

typedef struct {
    PCHAR   Original;
    PCHAR   Buffer;
    UINT32  Size;
    UINT32  Length;

    BOOL    Endian;
} PARSER, *PPARSER;

VOID   ParserNew( PPARSER parser, PBYTE buffer, UINT32 size );
VOID   ParserDecrypt( PPARSER parser, PBYTE Key, PBYTE IV );
INT    ParserGetInt32( PPARSER parser );
INT64  ParserGetInt64( PPARSER parser );
BOOL   ParserGetBool( PPARSER parser );
PBYTE  ParserGetBytes( PPARSER parser, PUINT32 size );
PWCHAR ParserGetWString( PPARSER parser, PUINT32 size );
VOID   ParserDestroy( PPARSER parser );

#endif
