# SPDX-License-Identifier: GPL-2.0-only
"""Independent CUW4 reader and deterministic ELF64 / PE32+ fixtures."""
import pathlib
import struct
import subprocess
import sys
import tempfile

pack = struct.pack
unpack = struct.unpack_from
STOP, NONE = 0xfffe, 0xffff
INLINE = 1 << 7
PAGE = 1 << 12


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


def elf(start=4096, length=64, program=None, extra=()):
    b = bytearray(1024)
    struct.pack_into("<16sHHIQQQIHHHHHH", b, 0, b"\x7fELF\x02\x01\x01", 3,
                     62, 1, 0, 64, 128, 0, 64, 56, 1, 64, 3, 1)
    struct.pack_into("<IIQQQQQQ", b, 64, 1, 5, 0, 0, 0, 1024, 1024, 4096)
    names = b"\0.shstrtab\0.eh_frame\0"
    b[320:320+len(names)] = names
    struct.pack_into("<IIQQQQ", b, 192, 1, 3, 0, 0, 320, len(names))
    cie = (bytes(4) + b"\x01zPLRS\0" + bytes.fromhex(
        "01 78 10 07 9b 00 00 00 00 1b 1b 0c 07 08 90 01"))
    frame = bytearray(pack("<I", len(cie)) + cie)
    # Push, remember, establish RBP, restore, breg7+24, undefined RA, restore RA.
    if program is None:
        program = bytes.fromhex(
            "41 0e 10 86 02 0a 02 03 0d 06 03 20 00 0b 41 0f 02 77 18 "
            "41 07 10 41 d0 41 08 06 2e 00 00")
    for pc, size, code in [(start, length, program), *extra]:
        fde = pack("<IiII", len(frame)+4, pc-(512+len(frame)+8), size, 4) + b"\0" + code
        frame += pack("<I", len(fde)) + fde
    frame += bytes(4)
    struct.pack_into("<IIQQQQ", b, 256, 11, 1, 2, 512, 512, len(frame))
    b[512:512+len(frame)] = frame
    struct.pack_into("<QQ", b, 64+32, len(b), len(b))
    return b


def page_chunks(stream, length):
    digits = [v for byte in stream for v in (byte & 15, byte >> 4)]
    pos = cur = 0

    def take(n):
        nonlocal pos
        assert pos + n <= len(digits)
        value = 0
        for digit in digits[pos:pos+n]:
            value = value * 16 + digit
        pos += n
        return value

    while cur < length:
        tag = take(1)
        if tag < 4:
            size, idx = tag*16 + take(1) + 1, take(1)
        elif tag < 8:
            size, idx = (tag-4)*16 + take(1) + 1, take(2)
            assert idx >= 16
        elif tag < 12:
            size, idx = (tag-8)*256 + take(2) + 1, take(2)
            assert size > 64
        elif tag == 12:
            size, idx = take(1) + 1, NONE
        elif tag == 13:
            size, idx = take(2) + 1, take(3)
            assert idx >= 256
        else:
            assert tag == 14
            size, idx = take(3) + 1, take(4)
            assert idx >= 256 or size > 1024
            assert idx >= 4096 or size > 256
            assert idx != NONE or size > 16
        assert cur + size <= length
        yield cur, idx
        cur += size
    if pos % 2:
        assert take(1) == 15
    assert pos == len(digits)


def decode(blob):
    magic, version, arch, bshift, limit, total, n, a, count, c, size, data, pages, directory = unpack(
        "<IHBB10I", blob)
    assert (magic, version, arch) == (0x34575543, 8, 1)
    assert 8 <= bshift <= 12
    block = 1 << bshift
    assert pages == (limit + block - 1) // block and pages and n and count <= STOP
    assert directory == 48 and a == directory + 4*(pages+1)
    assert c == ((a + n + 3) & ~3) and data == c + 8*count
    assert total == len(blob) == data + size
    offsets = unpack(f"<{pages+1}I", blob, directory)
    assert offsets[0] == 0 and offsets[-1] == n
    chunks = []
    refs = [0]*count
    for page, (lo, hi) in enumerate(zip(offsets, offsets[1:])):
        assert lo < hi <= n
        base = page*block
        for low, idx in page_chunks(blob[a+lo:a+hi], min(block, limit-base)):
            chunks.append((base+low, idx))
            if idx < STOP:
                refs[idx] += 1
    assert all(refs) and refs == sorted(refs, reverse=True)
    rules = {}
    for i, (pc, idx) in enumerate(chunks):
        end = chunks[i+1][0] if i+1 < len(chunks) else limit
        assert pc < end
        assert pc // block == (end-1) // block
        if idx in (STOP, NONE):
            rules[pc] = idx
            continue
        assert idx < count
        offset, nr, kind, flags = unpack("<IHBB", blob, c + idx*8)
        if flags & INLINE:
            cfa, fp, ra, rule, reserved = unpack("<hhbBB", blob, c + idx*8)
            ra *= 8
            assert not reserved and not rule & 0xf0 and (rule & 3) < 2
            assert bool(rule & 4) == (ra != -8) and (rule & 8 or fp == 0)
            rules[pc] = (rule & 3, cfa, ra, fp if rule & 8 else None, flags & ~INLINE)
            continue
        pos = data + offset
        assert nr and kind <= 2
        prev = -1
        for j in range(nr):
            off, = unpack("<" + "BHI"[kind], blob, pos)
            pos += 1 << kind
            assert prev < off < end-pc and (j or not off)
            prev = off
            rule = blob[pos]
            pos += 1
            width = rule >> 5
            assert width < 3 and (rule & 3) < 2 and not rule & 16
            num = 1 + bool(rule & 4) + bool(rule & 8)
            fields = unpack("<" + "bhi"[width]*num, blob, pos)
            pos += num << width
            cfa, *args = [v * (8 if width < 2 else 1) for v in fields]
            ra = args.pop(0) if rule & 4 else -8
            fp = args[0] if rule & 8 else None
            if nr == 1:
                assert (not -32768 <= cfa <= 32767 or (ra & 7) or
                        not -1024 <= ra <= 1016 or
                        (fp is not None and not -32768 <= fp <= 32767))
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
        struct.pack_into("<I", image, 152 + 56, 4*PAGE)
        struct.pack_into("<I", image, 1024 + 2*12 + 4, 4*PAGE)
        chunks, r = convert(image)
        assert r[2*PAGE] == r[3*PAGE] == r[0x1081]
        chunks, r = convert(elf())
        assert r[4096] == (0, 8, -8, None, 1)
        assert r[4097] == (0, 16, -8, -16, 1)
        assert r[4100] == (1, 16, -8, -16, 1)
        assert r[4132] == r[4097] and r[4133][1] == 24
        assert r[4134] == STOP and r[4135] == r[4133] and r[4136][3] is None

        # One-off sequences stay as individual FREs, including across pages.
        chunks, r = convert(elf(PAGE-2, 2*PAGE+16, bytes.fromhex("43 0e 10 42 0e 18")))
        assert [pc for pc, _ in chunks] == [0, PAGE-2, PAGE, PAGE+1, PAGE+3, 2*PAGE, 3*PAGE]
        assert r[PAGE] == r[PAGE-2] and r[PAGE-2][1] == 8
        assert r[PAGE+1][1] == 16 and r[PAGE+3][1] == 24
        assert chunks[-1][1] == chunks[-2][1] == chunks[-3][1]
        assert r[2*PAGE] == r[3*PAGE] == r[PAGE+3]

        # A frequent two-row suffix starts 62 bytes into the function.
        # Its first instance straddles a page and needs a rebased first row.
        program = bytes.fromhex("7e 0e 10 43 0e 18")
        extra = [(PAGE+4+i*68, 68, program) for i in range(16)]
        chunks, r = convert(elf(PAGE-64, 68, program, extra))
        code = [c for c in chunks if c[1] != NONE]
        assert [pc for pc, _ in code[:3]] == [PAGE-64, PAGE-2, PAGE]
        assert r[PAGE] == r[PAGE-2] and r[PAGE+1][1] == 24
        for pc, _, _ in extra:
            assert r[pc+62] == r[PAGE] and r[pc+65] == r[PAGE+1]
        assert [pc for pc, _ in code[3:]] == [p for pc, _, _ in extra for p in (pc, pc+62)]

        # A 23-byte gap is eligible, a 24-byte gap forces a split.
        for gap in (23, 24):
            program = bytes([0x40 + gap, 0x0e, 16])
            extra = [(i*32, 32, program) for i in range(1, 16)]
            chunks, r = convert(elf(0, 32, program, extra))
            assert len(chunks) == (16 if gap == 23 else 32)
            assert all(r[i*32+gap][1] == 16 for i in range(16))

        # Mine the same eight-row prefix even when the final CFA varies.
        prefix = b"".join(bytes([0x57, 0x0e, i*8]) for i in range(2, 9))
        extra = [(i*192, 192, prefix + bytes([0x58, 0x0e, 72+i])) for i in range(1, 16)]
        chunks, r = convert(elf(0, 192, prefix + bytes.fromhex("58 0e 48"), extra))
        starts = dict(chunks)
        assert sum(1 for i in range(16) if starts.get(i*192) == 0) >= 14
        for i in range(16):
            assert [r[i*192+j*23][1] for j in range(8)] == list(range(8, 65, 8))
            assert r[i*192+185][1] == 72+i

        # The pair occurs 16 times, but only four uses remain once the
        # longer triple wins. Those four no longer pay for a separate CDE.
        triple = bytes.fromhex("41 0e 10 41 0e 18")
        extra = [(i*8, 8, triple if i < 12 else triple[:3]) for i in range(1, 16)]
        chunks, r = convert(elf(0, 8, triple, extra))
        assert chunks[:12] == [(i*8, 0) for i in range(12)]
        assert [pc for pc, _ in chunks[12:]] == [i*8+j for i in range(12, 16) for j in (0, 1)]

        # An oversized prologue must split at a row, preserving both CFAs.
        advance = b"\x04" + pack("<I", PAGE)
        chunks, r = convert(elf(0, 3*PAGE+1, advance + b"\x0e\x10" + advance + b"\x0e\x18"))
        assert [r[i*PAGE][1] for i in range(4)] == [8, 16, 24, 24]

        # Leading gaps and undefined RA repeat, even in a table without CDEs.
        chunks, r = convert(elf(3*PAGE-1, 2*PAGE+1, bytes.fromhex("07 10")))
        assert chunks == [(0, NONE), (PAGE, NONE), (2*PAGE, NONE),
                          (3*PAGE-1, STOP), (3*PAGE, STOP), (4*PAGE, STOP)]
        # Unsupported RA rules still allow fallback, even before 16B alignment.
        chunks, r = convert(elf(program=bytes.fromhex("41 08 10 41 d0")))
        assert r[4097] == NONE and r[4098] == r[4096]
        chunks, r = convert(elf(program=bytes.fromhex("4f 08 10 41 d0")))
        assert r[4096 + 15] == NONE and r[4096 + 16] == r[4096]
        # Raw signed offsets, signal flag and the first values that spill.
        for code, expected, inline in [
                ("0e ff ff 01 86 80 20 90 80 01", (0, 32767, -1024, -32768, 1), True),
                ("0e 80 80 02", (0, 32768, -8, None, 1), False),
                ("0e 80 80 04", (0, 65536, -8, None, 1), False),
                ("86 81 20", (0, 8, -8, -32776, 1), False),
                ("90 81 01", (0, 8, -1032, None, 1), False)]:
            chunks, r = convert(elf(0, 2*PAGE, bytes.fromhex(code)))
            assert chunks == [(0, 0), (PAGE, 0)] and r[0] == r[PAGE] == expected
            blob = dst.read_bytes()
            count, c, size = unpack("<III", blob, 24)
            assert count == 1 and (size == 0) == inline
            assert bool(blob[c+7] & INLINE) == inline
            if not inline:
                assert unpack("<H", blob, c+4) == (1,)

        # Golden bytes for length thresholds, short/long NONE, STOP and pad.
        for start, length, code, expected in [
                (0, 64, b"", "f3 f0"),
                (0, 65, b"", "48 00 f0"),
                (0, 1024, b"", "fb 0f f0"),
                (0, 1025, b"", "4e 00 00 00"),
                (16, 1, b"", "fc 00 f0"),
                (17, 1, b"", "0e 01 ff ff 00 f0"),
                (0, PAGE, b"", "fe ff 00 00"),
                (0, PAGE, bytes.fromhex("07 10"), "fe ff ff ef")]:
            convert(elf(start, length, code))
            blob = dst.read_bytes()
            n, offset = unpack("<II", blob, 16)
            assert blob[offset:offset+n] == bytes.fromhex(expected)

        # A late, frequent CDE moves to slot zero. Exercise the index
        # thresholds independently of the length thresholds.
        def cfa(i):
            return bytes([0x0e, 0x80 | (i & 127), 1 + (i >> 7)])

        extra = [(i, 1, cfa(i)) for i in range(1, 257)]
        extra.extend([(257, 1, cfa(256)), (258, 1, cfa(256))])
        chunks, r = convert(elf(0, 1, cfa(0), extra))
        assert [idx for _, idx in chunks] == [*range(1, 257), 0, 0, 0]
        assert [r[i][1] for i in range(257)] == list(range(128, 385))
        assert r[256] == r[257] == r[258]

        # Index 16 uses four nibbles. Index 4095 fits six nibbles up to
        # 256 bytes, then spills. Index 4096 always needs a full escape.
        for length in (256, 257):
            extra = [(i, 1, cfa(i)) for i in range(1, 4095)]
            extra += [(PAGE, length, cfa(4095)), (PAGE+length, 1, cfa(4096))]
            chunks, r = convert(elf(0, 1, cfa(0), extra))
            assert [idx for _, idx in chunks] == [*range(4097)]
            blob = dst.read_bytes()
            n, a = unpack("<II", blob, 16)
            assert blob[a+24:a+26] == bytes.fromhex("04 01")
            tail = "fd ff ff" if length == 256 else "1e 00 f0 ff"
            assert blob[a:a+n].endswith(bytes.fromhex(tail + " 0e 00 01 00"))

        for f in (exe, *sys.argv[2:]):
            convert(pathlib.Path(f).read_bytes())
        for data in [elf()[:530], pe()[:1024], b"", b"MZ", b"\x7fELF"]:
            src.write_bytes(data)
            rc = subprocess.run([exe, src, dst], stderr=subprocess.DEVNULL).returncode
            assert rc == 1, rc
    print("PASS CUW4 structure, DWARF, PE, malformed inputs")


if __name__ == "__main__":
    main()
