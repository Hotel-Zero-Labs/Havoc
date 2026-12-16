MAKEFLAGS += -s

# make sure the native toolchain sees a usable temp dir. some shells
# spawn make with a stripped environment in which case gcc falls back to
# the windows dir which it can't write to
export TMP
export TEMP

# python3 on linux. the windows py launcher works too, just pass
# PYTHON="py -3.12" on the make command line there
PYTHON    ?= python3

CC        ?= x86_64-w64-mingw32-gcc
# no -fPIC on purpose: on x64 pe the default codegen is already fully
# rip relative and -fPIC only adds .refptr indirection slots for the
# globals which would need base relocations at load time
CFLAGS    ?= -c -Os -fno-asynchronous-unwind-tables -masm=intel -fno-ident -fpack-struct=8 -falign-functions=1 -s -ffunction-sections -fdata-sections -falign-jumps=1 -w -falign-labels=1 -fno-jump-tables -Iinclude -DTRANSPORT_HTTP -DSHELLCODE -DCONFIG_BYTES={0x00} -DCONFIG_SIZE=1024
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

# the flat position independent blob. no loader stub, no pe parse at
# runtime, one contiguous region. the entry stub lands at offset zero
all: Build/wraith.x64.pic.bin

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

Build/Entry.o: src/asm/Entry.s | Build
	$(CC) -c $< -o $@

Build/wraith.x64.pic.exe: $(OBJS) Build/Entry.o | Build
	$(CC) -nostdlib -mwindows -Os -fno-asynchronous-unwind-tables -fno-ident -fpack-struct=8 -falign-functions=1 -s -fno-jump-tables -w -Wl,--no-seh,--enable-stdcall-fixup,--gc-sections,--disable-runtime-pseudo-reloc -e WraithPicEntry Build/Entry.o $(filter-out Build/MainDll.o,$(OBJS)) -o $@
	# the audit gate. an absolute relocation here means something baked a
	# fixed address into the image and the blob would crash everywhere
	# except at the link base
	objdump -r $(filter-out Build/MainDll.o,$(OBJS)) Build/Entry.o | grep -E "R_X86_64_(64|32)" && { echo "absolute relocations - not pic"; exit 1; } || true

Build/wraith.x64.pic.bin: Build/wraith.x64.pic.exe | Build
	$(PYTHON) scripts/extract_blob.py $< $@

# the srdi variant: kaynldr stub + dll. for flows that expect a demon
# style .bin
srdi: Build/wraith.x64.bin

Build/wraith.x64.dll: $(OBJS) | Build
	$(CC) $(LDFLAGS) $(OBJS) -o $@

Build/wraith.x64.bin: Build/wraith.x64.dll | Build
	cat ../Shellcode.x64.bin Build/wraith.x64.dll > $@
	# kaynldr probes a false mz inside its own stub. the probe lands ~0x4c90
	# into the blob so pad the bin to keep it in bounds. see the builder.
	$(PYTHON) -c "import sys; d=open('Build/wraith.x64.bin','ab'); d.write(b'\x00' * max(0, 0x5000 - __import__('os').path.getsize('Build/wraith.x64.bin'))); d.close()"

clean:
	rm -rf Build
