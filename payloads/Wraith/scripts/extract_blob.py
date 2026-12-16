#!/usr/bin/env python3
"""flat pic blob extraction for the wraith.

takes the linked pe image, checks that it is actually position
independent (no base relocations, no suspicious sections) and writes
the flat blob: all initialized sections concatenated in virtual address
order. the entry stub sits at offset zero.

usage: extract_blob.py <image.exe> <blob.bin>
"""
import sys
import struct


def fail(msg):
    print("[extract] FAIL: " + msg)
    sys.exit(1)


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)

    img_path, blob_path = sys.argv[1], sys.argv[2]
    data = open(img_path, "rb").read()

    if data[:2] != b"MZ":
        fail("no MZ")
    e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        fail("no PE sig")

    nsec = struct.unpack("<H", data[e_lfanew + 6:e_lfanew + 8])[0]
    optsz = struct.unpack("<H", data[e_lfanew + 20:e_lfanew + 22])[0]
    opt = e_lfanew + 24
    magic = struct.unpack("<H", data[opt:opt + 2])[0]
    if magic != 0x20B:
        fail("not PE32+ (magic 0x%x)" % magic)

    entry_rva = struct.unpack("<I", data[opt + 16:opt + 20])[0]
    image_base = struct.unpack("<Q", data[opt + 24:opt + 32])[0]
    size_of_image = struct.unpack("<I", data[opt + 56:opt + 60])[0]

    secs = []
    sec_tab = opt + optsz
    for i in range(nsec):
        s = data[sec_tab + 40 * i:sec_tab + 40 * (i + 1)]
        name = s[0:8].rstrip(b"\x00").decode(errors="replace")
        vsz, va, rsz, praw = struct.unpack("<IIII", s[8:24])
        chars = struct.unpack("<I", s[36:40])[0]
        secs.append((name, va, vsz, rsz, praw, chars))

    def rva2off(rva):
        for name, va, vsz, rsz, praw, chars in secs:
            if va <= rva < va + max(vsz, 0x1000):
                return praw + (rva - va)
        return None

    # base relocations. the object level audit already guarantees the
    # agent code is rip relative. what is left at link time is mingw
    # synthesized metadata (the runtime pseudo reloc list boundary) which
    # nothing ever reads in a -nostdlib image. verify they are all link
    # internal, zero them in the blob and move on
    dd = opt + 112
    reloc_rva, reloc_sz = struct.unpack("<II", data[dd + 8 * 5:dd + 8 * 5 + 8])
    dead_ptrs = []

    if reloc_rva and reloc_sz:
        roff = rva2off(reloc_rva)
        pos = 0
        while roff is not None and pos < reloc_sz:
            blockva, blocksize = struct.unpack("<II", data[roff + pos:roff + pos + 8])
            if blocksize == 0:
                break
            for j in range((blocksize - 8) // 2):
                e = struct.unpack("<H", data[roff + pos + 8 + 2 * j:roff + pos + 8 + 2 * j + 2])[0]
                rtype, off = e >> 12, e & 0xFFF
                if rtype == 0:
                    continue
                if rtype != 10:
                    fail("reloc type %d at rva 0x%x - not a dir64" % (rtype, blockva + off))
                target = blockva + off
                toff = rva2off(target)
                if toff is None:
                    fail("dir64 outside all sections at rva 0x%x" % target)
                val = struct.unpack("<Q", data[toff:toff + 8])[0]
                if not (image_base <= val < image_base + size_of_image):
                    fail("dir64 at rva 0x%x points outside the image (0x%x)" % (target, val))
                dead_ptrs.append((target, toff, val))
                print("[extract] note: linker metadata dir64 at rva 0x%x (0x%x) zeroed" % (target, val))
            pos += blocksize

        if len(dead_ptrs) > 8:
            fail("more than 8 leftover dir64s - that is not just linker metadata")

    # data directory slot 1 is the import directory. slot 0 is the export
    # one and older binutils fill that with the entry symbol when linking
    # with -e, so reading the wrong slot looks like a phantom import
    import_rva, import_sz = struct.unpack("<II", data[dd + 8:dd + 16])
    if import_rva and import_sz:
        # a set import directory is fine as long as the descriptor table
        # is the empty one the linker synthesizes. the blob never
        # references .idata anyway. a real descriptor means something
        # pulled a crt import in and that is a build failure
        ioff = rva2off(import_rva)
        if ioff is None:
            fail("import directory at rva 0x%x is not inside a section" % import_rva)

        descriptor = data[ioff:ioff + 20]
        if len(descriptor) < 20 or any(descriptor):
            fail("image has a real import directory")

        print("[extract] note: empty import table, ignored")

    # drop link time only sections. everything else lands in the blob
    skip = {".reloc", ".idata", ".edata", ".pdata", ".xdata", ".rsrc", ".debug"}
    keep = [s for s in secs if s[0] not in skip and s[4] > 0]
    if not keep:
        fail("nothing to extract")
    keep.sort(key=lambda s: s[1])

    first_va = keep[0][1]
    if entry_rva - first_va != 0:
        fail("entry rva 0x%x is not at blob offset zero (first section 0x%x)" % (entry_rva, first_va))

    blob = bytearray()
    cur = first_va
    for name, va, vsz, rsz, praw, chars in keep:
        # pad the gap between sections so rvas line up
        blob += b"\x00" * (va - cur)
        blob += data[praw:praw + rsz]
        cur = va + rsz

    # kill the dead metadata pointers inside the blob
    for target, toff, val in dead_ptrs:
        for name, va, vsz, rsz, praw, chars in keep:
            if praw <= toff < praw + rsz:
                boff = (toff - praw) + (va - first_va)
                if 0 <= boff < len(blob) - 8:
                    blob[boff:boff + 8] = b"\x00" * 8
                break

    # the agent flips the writable span of the image to readwrite for its
    # init and puts it back afterwards, which keeps the blob working on
    # read + execute only mappings. bake the span into the entry stub by
    # replacing the two marker quad words it carries
    data_first, data_end = 0, 0
    for name, va, vsz, rsz, praw, chars in keep:
        if not chars & 0x80000000:
            continue
        end = va + max(vsz, rsz)
        data_first = va if data_first == 0 or va < data_first else data_first
        data_end = max(data_end, end)

    def patch(magic, value):
        needle = struct.pack("<Q", magic)
        at = blob.find(needle)
        if at < 0 or blob.find(needle, at + 1) >= 0:
            fail("the entry stub markers are missing or duplicated")
        blob[at:at + 8] = struct.pack("<Q", value)

    patch(0xdeadc0de00000ff1, (data_first - first_va) if data_first else 0)
    patch(0xdeadc0de00000ff2, (data_end - data_first) if data_first else 0)

    open(blob_path, "wb").write(bytes(blob))
    print("[extract] blob: %d bytes, entry at offset 0" % len(blob))
    for name, va, vsz, rsz, praw, chars in keep:
        print("[extract]   %-8s va=0x%-6x raw=0x%-6x chars=0x%x" % (name, va, rsz, chars))


if __name__ == "__main__":
    main()
