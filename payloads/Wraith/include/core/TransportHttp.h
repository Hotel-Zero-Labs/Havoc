#ifndef WRAITH_TRANSPORTHTTP_H
#define WRAITH_TRANSPORTHTTP_H

typedef struct _BUFFER {
    PVOID  Buffer;
    SIZE_T Length;
} BUFFER, *PBUFFER;

BOOL HttpSend( PBUFFER Send, PBUFFER Resp );
DWORD HttpQueryStatus( HANDLE Request );

#endif
