# SPDX-License-Identifier: GPL-2.0-only
"""Independent CUW1 reader and deterministic ELF64 / PE32+ fixtures."""
import pathlib
import struct
import subprocess
import sys
import tempfile

pack = struct.pack
unpack = struct.unpack_from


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


def elf():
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
    # push, remember, establish RBP, restore, breg7+24, explicit gap, restore RA
    program = bytes.fromhex(
        "41 0e 10 86 02 0a 02 03 0d 06 03 20 00 0b 41 0f 02 77 18 "
        "41 07 10 41 d0 41 08 06 2e 00 00")
    fde = pack("<IiII", len(frame)+4, 4096-(512+len(frame)+8), 64, 4) + b"\0" + program
    frame += pack("<I", len(fde)) + fde + bytes(4)
    struct.pack_into("<IIQQQQ", b, 256, 11, 1, 2, 512, 512, len(frame))
    b[512:512+len(frame)] = frame
    return b


def decode(blob):
    magic, version, arch, flags, total, n, a, count, c, size, data, x, y = unpack(
        "<IHH10I", blob)
    assert (magic, version, arch, flags, x, y) == (0x31575543, 1, 1, 0, 0, 0)
    assert 48 == a and c == a + 8*n and data == c + 8*count
    assert total == len(blob) == data + size
    chunks = [unpack("<IHH", blob, a + i*8) for i in range(n)]
    assert chunks[-1][1:] == (65535, 0)
    rules = {}
    for (pc, idx, delta), (end, _, _) in zip(chunks, chunks[1:]):
        assert pc < end
        if idx == 65535:
            continue
        assert idx < count
        offset, nr, kind, flags = unpack("<IHBB", blob, c + idx*8)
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
            assert width < 3 and (rule & 3) < 2
            num = 1 + bool(rule & 4) + bool(rule & 8)
            fields = unpack("<" + "bhi"[width]*num, blob, pos)
            pos += num << width
            cfa, *args = [v * (8 if width < 2 else 1) for v in fields]
            if not rule & 3:
                cfa += 8*delta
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
        assert len({idx for _, idx, _ in chunks if idx != 65535}) == 2
        exits = pe()
        exits[512+16:512+21] = bytes.fromhex("48 83 c4 20 c3")
        exits[512+56:512+64] = bytes.fromhex("48 81 c4 20 00 00 00 c3")
        # push rbp, push r12, sub rsp,32, lea rbp,[rsp+16]
        exits[1552:1564] = bytes.fromhex("01 0c 04 15 0c 03 07 32 03 c0 01 50")
        exits[576:588] = bytes.fromhex("55 41 54 48 83 ec 20 48 8d 6c 24 10")
        exits[608:616] = bytes.fromhex("48 8d 65 10 41 5c 5d c3")
        exits[629:640] = bytes.fromhex("48 8d a5 10 00 00 00 41 5c 5d c3")
        chunks, r = convert(exits)

        def rule(pc):
            return r[max(a for a in r if a <= pc)][:4]

        for ret in (0x1014, 0x103f):
            assert rule(ret - 1) == (0, 40, -8, None)
            assert rule(ret) == (0, 8, -8, None)
        assert rule(0x1015) == (0, 40, -8, None)
        for pop in (0x1064, 0x107c):
            assert rule(pop - 1) == (1, 40, -8, -16)
            assert rule(pop) == rule(pop + 1) == (0, 24, -8, -16)
            assert rule(pop + 2) == (0, 16, -8, -16)
            assert rule(pop + 3) == (0, 8, -8, None)
        assert rule(0x1068) == (1, 40, -8, -16)
        exits[512+19] = 8  # inconsistent stack restoration
        chunks, r = convert(exits)
        assert (0x1014, 65535, 0) in chunks and r[0x1015][1] == 40
        exits[528:534] = bytes.fromhex("48 83 c4 20 eb 01")
        chunks, r = convert(exits)
        assert (0x1014, 65535, 0) in chunks and r[0x1016][1] == 40
        chunks, r = convert(elf())
        assert r[4096] == (0, 8, -8, None, 1)
        assert r[4097] == (0, 16, -8, -16, 1)
        assert r[4100] == (1, 16, -8, -16, 1)
        assert r[4132] == r[4097] and r[4133][1] == 24
        assert (4134, 65535, 0) in chunks and r[4136][3] is None
        for f in (exe, *sys.argv[2:]):
            convert(pathlib.Path(f).read_bytes())
        for data in [elf()[:530], pe()[:1024], b"", b"MZ", b"\x7fELF"]:
            src.write_bytes(data)
            rc = subprocess.run([exe, src, dst], stderr=subprocess.DEVNULL).returncode
            assert rc == 1, rc
    print("PASS CUW1 structure, DWARF, PE, malformed inputs")


if __name__ == "__main__":
    main()
