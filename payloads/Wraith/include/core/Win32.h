#ifndef WRAITH_WIN32_H
#define WRAITH_WIN32_H

#include <common/Macros.h>

#define HASH_KEY 5381

ULONG  HashEx( PVOID String, ULONG Length, BOOL Upper );
PVOID  LdrModulePeb( DWORD Hash );
PVOID  LdrFunctionAddr( PVOID Module, DWORD Hash );
PVOID  LdrModuleLoad( LPCSTR ModuleName );

#endif
