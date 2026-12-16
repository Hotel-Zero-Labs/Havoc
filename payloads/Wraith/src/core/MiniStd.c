#include <Wraith.h>

SIZE_T StringLengthA(
    IN LPCSTR String
) {
    LPCSTR Base = String;

    if ( ! String ) {
        return 0;
    }

    while ( * String ) {
        ++String;
    }

    return String - Base;
}

SIZE_T StringLengthW(
    IN LPCWSTR String
) {
    LPCWSTR Base = String;

    if ( ! String ) {
        return 0;
    }

    while ( * String ) {
        ++String;
    }

    return String - Base;
}

UINT64 GetSystemFileTime(
    VOID
) {
    FILETIME      FileTime   = { 0 };
    LARGE_INTEGER LargeInt   = { 0 };

    Instance->Win32.GetSystemTimeAsFileTime( &FileTime );

    LargeInt.LowPart  = FileTime.dwLowDateTime;
    LargeInt.HighPart = FileTime.dwHighDateTime;

    return LargeInt.QuadPart;
}

ULONG RandomNumber32(
    VOID
) {
    ULONG Seed = 0;

    /* seed from the timestamp counter. keeps the api table small */
    Seed = ( ULONG ) __rdtsc();

    if ( ! Instance->Win32.RtlRandomEx ) {
        return Seed;
    }

    Seed = Instance->Win32.RtlRandomEx( &Seed );
    Seed = Instance->Win32.RtlRandomEx( &Seed );

    /* keep it in the positive int32 range. the teamserver parses ids
     * as signed ints so anything above 0x7fffffff breaks it */
    Seed = ( Seed % ( LONG_MAX - 2 + 1 ) ) + 2;

    return Seed % 2 == 0 ? Seed : Seed + 1;
}
