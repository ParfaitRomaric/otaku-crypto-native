#!/usr/bin/env python3
# Diagnostic only (iOS counterpart of elf-sections.py): prints "<kind> <name> <size> <sha256>" for
# every load command and every section of a thin 64-bit little-endian Mach-O file, so that two
# builds that differ can be compared piece by piece (__TEXT,__text, LC_UUID, LC_CODE_SIGNATURE...).
# Standard library only.
import hashlib
import struct
import sys

LC_SEGMENT_64 = 0x19
ZEROFILL = {0x1, 0xC, 0x12}  # S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL: no bytes


def pieces(path):
    with open(path, "rb") as f:
        data = f.read()
    magic, = struct.unpack_from("<I", data, 0)
    if magic != 0xFEEDFACF:
        raise SystemExit(f"{path}: not a thin 64-bit little-endian Mach-O file")
    ncmds, = struct.unpack_from("<I", data, 16)
    pos = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, pos)
        body = data[pos:pos + size]
        yield "command", f"0x{cmd:x}", size, hashlib.sha256(body).hexdigest()
        if cmd == 0x1D:  # LC_CODE_SIGNATURE: the signature blob itself
            off, length = struct.unpack_from("<II", data, pos + 8)
            yield "blob", "code-signature", length, hashlib.sha256(data[off:off + length]).hexdigest()
        if cmd == LC_SEGMENT_64:
            nsects, = struct.unpack_from("<I", data, pos + 64)
            for i in range(nsects):
                s = pos + 72 + i * 80
                sect = data[s:s + 16].rstrip(b"\0").decode()
                seg = data[s + 16:s + 32].rstrip(b"\0").decode()
                sect_size, = struct.unpack_from("<Q", data, s + 40)
                offset, = struct.unpack_from("<I", data, s + 48)
                flags, = struct.unpack_from("<I", data, s + 64)
                raw = b"" if (flags & 0xFF) in ZEROFILL else data[offset:offset + sect_size]
                yield "section", f"{seg},{sect}", sect_size, hashlib.sha256(raw).hexdigest()
        pos += size


for path in sys.argv[1:]:
    for kind, name, size, digest in pieces(path):
        print(f"{kind} {name} {size} {digest}")
