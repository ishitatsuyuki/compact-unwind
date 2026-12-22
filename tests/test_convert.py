# SPDX-License-Identifier: GPL-2.0-only
"""Independent CUW2 reader and deterministic ELF64 / PE32+ fixtures."""
import pathlib
import struct
import subprocess
import sys
import tempfile

pack = struct.pack
unpack = struct.unpack_from
STOP, NONE = 0xfffe, 0xffff
PAGE = 1 << 16


def pe():
    b = bytearray(2048)

    def write(off, fmt, *values):
        struct.pack_into("<" + fmt, b, off, *values)

    b[:2] = b"MZ"
    write(60, "I", 128)
    write(128, "4sHH12xHH", b"PE", 0x8664, 3, 240, 0x22)
    opt = 152
    write(opt, "H", 0x20b)
    write(opt + 24, "QII", 0x140000000, 4096, 512)
    write(opt + 56, "II", 16384, 512)
    write(opt + 108, "I", 16)
    write(opt + 136, "II", 8192, 36)
    for i, name in enumerate((b".text", b".pdata", b".xdata")):
        write(392 + i * 40, "8sIIII12xI", name, 512, (i+1)*4096, 512,
              (i+1)*512, 0x40000040 if i else 0x60000020)
        write(1024 + i*12, "III", 4096 + i*64, 4160 + i*64, 12288 + i*16)
    b[512:516] = bytes.fromhex("48 83 ec 20")
    b[576:580] = bytes.fromhex("48 83 ec 40")
    b[1536:1544] = bytes.fromhex("01 04 01 00 04 32 00 00")
    b[1552:1560] = bytes.fromhex("01 04 01 00 04 72 00 00")
    # CHAININFO, inherited first prologue, then push RBP.
    b[1568:1576] = bytes.fromhex("21 01 01 00 01 50 00 00")
    b[1576:1588] = b[1024:1036]
    return b


def elf(start=4096, length=64, program=None):
    b = bytearray(1024)
    struct.pack_into("<16sHHIQQQIHHHHHH", b, 0, b"\x7fELF\x02\x01\x01", 3,
                     62, 1, 0, 64, 128, 0, 64, 56, 1, 64, 3, 1)
    struct.pack_into("<IIQQQQQQ", b, 64, 1, 5, 0, 0, 0, 1024, 1024, 4096)
    names = b"\0.shstrtab\0.eh_frame\0"
    b[320:320+len(names)] = names
    struct.pack_into("<IIQQQQ", b, 192, 1, 3, 0, 0, 320, len(names))
    cie = (bytes(4) + b"\x01zPLRS\0" + bytes.fromhex(
        "01 78 10 07 9b 00 00 00 00 1b 1b 0c 07 08 90 01"))
    frame = pack("<I", len(cie)) + cie
    # Push, remember, establish RBP, restore, breg7+24, undefined RA, restore RA.
    if program is None:
        program = bytes.fromhex(
            "41 0e 10 86 02 0a 02 03 0d 06 03 20 00 0b 41 0f 02 77 18 "
            "41 07 10 41 d0 41 08 06 2e 00 00")
    fde = pack("<IiII", len(frame)+4, start-(512+len(frame)+8), length, 4) + b"\0" + program
    frame += pack("<I", len(fde)) + fde + bytes(4)
    struct.pack_into("<IIQQQQ", b, 256, 11, 1, 2, 512, 512, len(frame))
    b[512:512+len(frame)] = frame
    return b


def decode(blob):
    magic, version, arch, limit, total, n, a, count, c, size, data, pages, directory = unpack(
        "<IHH10I", blob)
    assert (magic, version, arch) == (0x32575543, 2, 1)
    assert pages == (limit + PAGE - 1) // PAGE and pages and n and count <= STOP
    assert directory == 48 and a == directory + 4*(pages+1)
    assert c == a + 4*n and data == c + 8*count
    assert total == len(blob) == data + size
    indices = unpack(f"<{pages+1}I", blob, directory)
    assert indices[0] == 0 and indices[-1] == n
    chunks = []
    for page, (lo, hi) in enumerate(zip(indices, indices[1:])):
        assert lo <= hi <= n
        for i in range(lo, hi):
            low, idx = unpack("<HH", blob, a + i*4)
            chunks.append((page*PAGE + low, idx))
    assert chunks[0][0] == 0
    rules = {}
    for i, (pc, idx) in enumerate(chunks):
        end = chunks[i+1][0] if i+1 < n else limit
        assert pc < end
        crosses = pc // PAGE != (end-1) // PAGE
        if idx in (STOP, NONE):
            assert not crosses
            rules[pc] = idx
            continue
        assert idx < count
        offset, nr, kind, flags = unpack("<IHBB", blob, c + idx*8)
        pos = data + offset
        assert nr and kind <= 2
        assert not crosses or (nr > 1 and end - pc < PAGE)
        prev = -1
        for j in range(nr):
            off, = unpack("<" + "BHI"[kind], blob, pos)
            pos += 1 << kind
            assert prev < off < end-pc and (j or not off)
            prev = off
            rule = blob[pos]
            pos += 1
            width = rule >> 5
            assert width < 3 and (rule & 3) < 2
            num = 1 + bool(rule & 4) + bool(rule & 8)
            fields = unpack("<" + "bhi"[width]*num, blob, pos)
            pos += num << width
            cfa, *args = [v * (8 if width < 2 else 1) for v in fields]
            ra = args.pop(0) if rule & 4 else -8
            fp = args[0] if rule & 8 else None
            rules[pc+off] = (rule & 3, cfa, ra, fp, flags)
    return chunks, rules


def main():
    if sys.argv[1] == "--fixture":
        pathlib.Path(sys.argv[2]).write_bytes(pe())
        return
    exe = sys.argv[1]
    with tempfile.TemporaryDirectory(dir="tests") as path:
        src, dst = (pathlib.Path(path) / name for name in ("in", "out"))

        def convert(data):
            src.write_bytes(data)
            subprocess.run([exe, src, dst], check=True)
            return decode(dst.read_bytes())

        chunks, r = convert(pe())
        assert r[0x1000][1] == 8 and r[0x1004][1] == 40 and r[0x1044][1] == 72
        assert r[0x1080][1] == 40 and r[0x1081][1:4] == (48, -8, -48)
        assert len({idx for _, idx in chunks if idx != NONE}) == 4
        # Extend the final chained PE body across two boundaries.
        image = pe()
        struct.pack_into("<I", image, 152 + 56, 3*PAGE)
        struct.pack_into("<I", image, 1024 + 2*12 + 4, 3*PAGE)
        chunks, r = convert(image)
        assert r[PAGE] == r[2*PAGE] == r[0x1081]
        chunks, r = convert(elf())
        assert r[4096] == (0, 8, -8, None, 1)
        assert r[4097] == (0, 16, -8, -16, 1)
        assert r[4100] == (1, 16, -8, -16, 1)
        assert r[4132] == r[4097] and r[4133][1] == 24
        assert r[4134] == STOP and r[4135] == r[4133] and r[4136][3] is None

        # The second prologue FRE lies on the next page. The body spans >128 KiB.
        chunks, r = convert(elf(PAGE-2, 2*PAGE+16, bytes.fromhex("43 0e 10 42 0e 18")))
        assert [pc for pc, _ in chunks] == [0, PAGE-2, PAGE+3, 2*PAGE, 3*PAGE]
        assert r[PAGE-2][1] == 8 and r[PAGE+1][1] == 16 and r[PAGE+3][1] == 24
        assert chunks[-1][1] == chunks[-2][1] == chunks[-3][1]
        assert r[2*PAGE] == r[3*PAGE] == r[PAGE+3]

        # A trailing epilogue can leave the final page with no starts.
        chunks, r = convert(elf(PAGE-64, 68, bytes.fromhex("7e 0e 10 43 0e 18")))
        assert [pc for pc, _ in chunks] == [0, PAGE-64, PAGE-2]
        assert r[PAGE+1][1] == 24

        # An oversized prologue must split at a row, preserving both CFAs.
        advance = b"\x04" + pack("<I", PAGE)
        chunks, r = convert(elf(0, 3*PAGE+1, advance + b"\x0e\x10" + advance + b"\x0e\x18"))
        assert [r[i*PAGE][1] for i in range(4)] == [8, 16, 24, 24]

        # Leading gaps and undefined RA repeat, even in a table without CDEs.
        chunks, r = convert(elf(3*PAGE-1, 2*PAGE+1, bytes.fromhex("07 10")))
        assert chunks == [(0, NONE), (PAGE, NONE), (2*PAGE, NONE),
                          (3*PAGE-1, STOP), (3*PAGE, STOP), (4*PAGE, STOP)]
        # Unsupported RA rules still allow fallback.
        chunks, r = convert(elf(program=bytes.fromhex("41 08 10 41 d0")))
        assert r[4097] == NONE and r[4098] == r[4096]
        for f in (exe, *sys.argv[2:]):
            convert(pathlib.Path(f).read_bytes())
        for data in [elf()[:530], pe()[:1024], b"", b"MZ", b"\x7fELF"]:
            src.write_bytes(data)
            rc = subprocess.run([exe, src, dst], stderr=subprocess.DEVNULL).returncode
            assert rc == 1, rc
    print("PASS CUW2 structure, DWARF, PE, malformed inputs")


if __name__ == "__main__":
    main()
