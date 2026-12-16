#ifndef WRAITH_COMMAND_H
#define WRAITH_COMMAND_H

#include <core/Parser.h>

/* commands */
#define DEMON_COMMAND_GET_JOB                   1
#define DEMON_COMMAND_NO_JOB                    10
#define DEMON_COMMAND_SLEEP                     11
#define DEMON_COMMAND_CHECKIN                   100

/* callbacks */
#define DEMON_OUTPUT                            90
#define DEMON_ERROR                             91
#define DEMON_EXIT                              92
#define DEMON_INITIALIZE                        99

typedef struct _COMMAND_ENTRY {
    UINT32 ID;
    VOID ( *Function ) ( PPARSER Parser );
} COMMAND_ENTRY, *PCOMMAND_ENTRY;

VOID CommandDispatcher( VOID );

VOID CommandsInit( VOID );

VOID CommandCheckin( PPARSER Parser );
VOID CommandSleep( PPARSER Parser );
VOID CommandExit( PPARSER Parser );

#endif
