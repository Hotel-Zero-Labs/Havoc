#include <Wraith.h>

VOID ParserNew( PPARSER Parser, PBYTE Buffer, UINT32 Size )
{
    if ( ! Parser ) {
        return;
    }

    Parser->Original = Instance->Win32.LocalAlloc( LPTR, Size );
    MemCopy( Parser->Original, Buffer, Size );

    Parser->Buffer = Parser->Original;
    Parser->Length = Size;
    Parser->Size   = Size;
}

VOID ParserDecrypt( PPARSER Parser, PBYTE Key, PBYTE IV )
{
    AESCTX AesCtx = { 0 };

    if ( ! Parser ) {
        return;
    }

    AesInit( &AesCtx, Key, IV );
    AesXCryptBuffer( &AesCtx, ( PUINT8 ) Parser->Buffer, Parser->Length );
}

INT ParserGetInt32( PPARSER Parser )
{
    INT32 IntBytes = 0;

    if ( ! Parser ) {
        return 0;
    }

    if ( Parser->Length < 4 ) {
        return 0;
    }

    MemCopy( &IntBytes, Parser->Buffer, 4 );

    Parser->Buffer += 4;
    Parser->Length -= 4;

    if ( ! Parser->Endian ) {
        return ( INT ) IntBytes;
    }

    return ( INT ) __builtin_bswap32( IntBytes );
}

INT64 ParserGetInt64( PPARSER Parser )
{
    INT64 IntBytes = 0;

    if ( ! Parser ) {
        return 0;
    }

    if ( Parser->Length < 8 ) {
        return 0;
    }

    MemCopy( &IntBytes, Parser->Buffer, 8 );

    Parser->Buffer += 8;
    Parser->Length -= 8;

    if ( ! Parser->Endian ) {
        return ( INT64 ) IntBytes;
    }

    return ( INT64 ) __builtin_bswap64( IntBytes );
}

BOOL ParserGetBool( PPARSER Parser )
{
    INT32 IntBytes = 0;

    if ( ! Parser ) {
        return 0;
    }

    if ( Parser->Length < 4 ) {
        return 0;
    }

    MemCopy( &IntBytes, Parser->Buffer, 4 );

    Parser->Buffer += 4;
    Parser->Length -= 4;

    if ( ! Parser->Endian ) {
        return IntBytes != 0;
    }

    return __builtin_bswap32( IntBytes ) != 0;
}

PBYTE ParserGetBytes( PPARSER Parser, PUINT32 Size )
{
    UINT32 Length = 0;
    PBYTE  Data   = NULL;

    if ( ! Parser ) {
        return NULL;
    }

    if ( Parser->Length < 4 ) {
        return NULL;
    }

    MemCopy( &Length, Parser->Buffer, 4 );
    Parser->Buffer += 4;

    if ( Parser->Endian ) {
        Length = __builtin_bswap32( Length );
    }

    Data = ( PBYTE ) Parser->Buffer;
    if ( ! Data ) {
        return NULL;
    }

    Parser->Length -= 4;
    Parser->Length -= Length;
    Parser->Buffer += Length;

    if ( Size ) {
        *Size = Length;
    }

    return Data;
}

PWCHAR ParserGetWString( PPARSER Parser, PUINT32 Size )
{
    return ( PWCHAR ) ParserGetBytes( Parser, Size );
}

VOID ParserDestroy( PPARSER Parser )
{
    if ( ! Parser ) {
        return;
    }

    if ( Parser->Original )
    {
        MemZero( Parser->Original, Parser->Size );
        Instance->Win32.LocalFree( Parser->Original );
        Parser->Original = NULL;
        Parser->Buffer   = NULL;
    }
}
