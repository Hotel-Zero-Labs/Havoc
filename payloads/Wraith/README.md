# Wraith

A minimal position independent agent for Havoc.

The Wraith speaks the exact same wire protocol as the Demon (same magic
value, same register layout, same task framing) which means the teamserver
treats every Wraith session like a Demon session. No server side changes
were needed to make it show up in the client.

By design it has **no post exploitation capabilities**. It registers,
checks in, sleeps and exits. Everything else the server sends gets skipped
on both ends. The point is a small, auditable base that operators extend
themselves - the whole agent is a few hundred lines of C.

## What it does

- Register + reconnect (reuses the register package, a known Agent ID gets
  treated as a reconnect by the teamserver)
- Task loop with `checkin`, `sleep` and `exit` implemented
- AES-256-CTR session crypto, keys generated on first use
- HTTP(S) transport through WinHttp, random host pick per request,
  custom headers / user agent / uri rotation from the listener config
- Kill date + working hours
- No import table. Every api is resolved through the PEB by hash (djb2,
  same hasher as the Demon) so the compiled image stays reflective-loader
  friendly

## Formats

- **Windows Shellcode (the default)**: a flat position independent blob.
  No loader stub, no pe headers, no relocations, one contiguous region
  with the entry at offset zero. Map it read + execute and start a thread
  at its base - that is all it needs. The few writes the init does into
  the image itself (the instance pointer and the command table) sit in
  the data span the extractor bakes into the entry stub: the agent turns
  those pages readwrite via a peb resolved VirtualProtect, runs its init
  and restores the original protection. No page holding code ever gets a
  writable protection, and nothing stays writable after init. A loader
  that only gives read + execute works, one that hands over rwx works
  too. `make` builds it.
- **Windows Dll / sRDI `.bin`**: the dll format for LoadLibrary use, or
  the kaynldr stub + dll layout via `make srdi` for flows that expect a
  demon style `.bin`.

## What it deliberately does not do

- No sleep obfuscation. The park is a plain
  `WaitForSingleObjectEx(NtCurrentProcess(), timeout, FALSE)` - a finite
  wait on a never signaled pseudo handle. That is the shape an injected
  hook engine can see and mask. Keep it that way, no forged contexts.
- No process injection, no BOFs, no token stuff, no syscalls

## Building

Generate it from the client: `Payloads -> Agent: Wraith`. Formats are
raw shellcode (loader stub + dll) and plain dll. The teamserver bakes the
listener config into the image at generate time.

For a quick local check without a listener:

    make          # Build/wraith.x64.bin (placeholder config, will not connect)

## Extending it

Adding a capability is three small steps:

1. Pick the command id. The teamserver already knows all Demon ids, see
   `teamserver/pkg/agent/commands.go`. Use the id that matches the
   operator command you want, do not invent new ones or the client won't
   know how to task it.
2. Implement the handler in `src/core/Command.c`:

       VOID CommandJob( PPARSER Parser )
       {
           PPACKAGE Package = PackageCreate( DEMON_COMMAND_JOB );
           ...
           PackageTransmit( Package );
       }

   The task body arrives decrypted, parse it with the `ParserGetX` calls.
   Answer with `PackageAddX` calls and `PackageTransmit`.
3. Register it in `CommandsInit` in `src/core/Command.c`:

       WraithCommands[ i ].ID       = DEMON_COMMAND_JOB;
       WraithCommands[ i ].Function = CommandJob;
       i++;

   The table gets filled at runtime. A static initializer would bake
   absolute function pointers into the image which breaks the flat pic
   build - the make fails the audit if you try.

If you need new apis, add the djb2 hash to `include/common/Defines.h`
(generate with `scripts/hash_func.py`), add the prototype to the table in
`include/Wraith.h` and resolve it in `WraithInit`. Modules that are not
always mapped get pulled in with `LdrModuleLoad` - the name is built on
the stack, never a static string.

Two rules to keep the flat blob buildable:

- no cross translation unit data. mingw routes every extern data access
  through a `.refptr` slot that needs a base relocation at load time.
  That is why the instance pointer is reached through `WraithInstanceGet`
  instead of a plain extern.
- no writable globals besides the ones the entry initializes. the config
  blob stays read only and gets parsed from a heap copy, the instance
  lives on the heap.

## Wire notes (gotchas that cost an evening once)

- agent -> teamserver is **big endian**, teamserver -> agent is
  **little endian**. The package helpers handle this, don't hand-roll
  buffer writes.
- The register request carries the AES key/iv in the clear inside the
  body. That's the protocol, not a bug (it's how the session key gets
  bootstrapped).
- `GetProcessMitigationPolicy` style apis missing from the mingw headers
  need hand written prototypes in the Win32 table - the `WIN_FUNC` macro
  is `__typeof__` based and fails for anything the headers don't declare.