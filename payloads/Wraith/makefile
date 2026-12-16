MAKEFLAGS += -s

# make sure the native toolchain sees a usable temp dir. some shells
# spawn make with a stripped environment in which case gcc falls back to
# the windows dir which it can't write to
export TMP
export TEMP

CC        ?= x86_64-w64-mingw32-gcc
CFLAGS    ?= -c -Os -fno-asynchronous-unwind-tables -masm=intel -fno-ident -fpack-struct=8 -falign-functions=1 -s -ffunction-sections -fdata-sections -falign-jumps=1 -w -falign-labels=1 -fPIC -Iinclude -DTRANSPORT_HTTP -DSHELLCODE -DCONFIG_BYTES={0x00} -DCONFIG_SIZE=1024
LDFLAGS   ?= -shared -e DllMain -Os -fno-asynchronous-unwind-tables -masm=intel -fno-ident -fpack-struct=8 -falign-functions=1 -s -ffunction-sections -fdata-sections -falign-jumps=1 -w -falign-labels=1 -fPIC -nostdlib -mwindows -Wl,-s,--no-seh,--enable-stdcall-fixup,--gc-sections

CORE = src/core/Win32.c      \
       src/core/MiniStd.c    \
       src/core/Parser.c     \
       src/core/Package.c    \
       src/core/Transport.c  \
       src/core/TransportHttp.c \
       src/core/Command.c

OBJS = Build/Win32.o   \
       Build/MiniStd.o \
       Build/Parser.o  \
       Build/Package.o \
       Build/Transport.o \
       Build/TransportHttp.o \
       Build/Command.o \
       Build/AesCrypt.o \
       Build/Wraith.o  \
       Build/MainDll.o

all: Build/wraith.x64.bin

Build:
	mkdir -p Build

Build/%.o: src/core/%.c | Build
	$(CC) $(CFLAGS) $< -o $@

Build/%.o: src/crypt/%.c | Build
	$(CC) $(CFLAGS) $< -o $@

Build/%.o: src/main/%.c | Build
	$(CC) $(CFLAGS) $< -o $@

Build/Wraith.o: src/Wraith.c | Build
	$(CC) $(CFLAGS) $< -o $@

Build/wraith.x64.dll: $(OBJS) | Build
	$(CC) $(LDFLAGS) $(OBJS) -o $@

Build/wraith.x64.bin: Build/wraith.x64.dll | Build
	cat ../Shellcode.x64.bin Build/wraith.x64.dll > $@
	# kaynldr probes a false mz inside its own stub. the probe lands ~0x4c90
	# into the blob so pad the bin to keep it in bounds. see the builder.
	py -3.12 -c "import sys; d=open('Build/wraith.x64.bin','ab'); d.write(b'\x00' * max(0, 0x5000 - __import__('os').path.getsize('Build/wraith.x64.bin'))); d.close()"

clean:
	rm -rf Build
