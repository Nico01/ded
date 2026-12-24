#!/usr/bin/env python3
"""Build the hand-made MZ test executables.

The .COM cases are NASM sources next to this file; the .EXE cases need
code at chosen file offsets (before the entry point, past 64K, in other
segments), which is easier to place byte by byte here than in NASM.
Usage: make_exe.py <output-dir>
"""
import struct
import sys
from pathlib import Path

HEADER = 0x20  # two paragraphs


def mz(size, ip, cs, placements):
    """An MZ file of `size` bytes, entry CS:IP, bytes at file offsets."""
    data = bytearray(size)
    pages, last = divmod(size, 512)
    if last:
        pages += 1
    header = struct.pack(
        "<2sHHHHHHHHHHHHH",
        b"MZ", last, pages, 0, HEADER // 16, 0, 0xFFFF,
        0, 0x100, 0, ip, cs, 0x1C, 0,
    )
    data[: len(header)] = header
    for offset, blob in placements.items():
        data[offset : offset + len(blob)] = blob
    return bytes(data)


def exe(img, relocs=()):
    """An MZ file with the given load image and relocation entries
    (offset, segment) in the image, entry 0000:0000."""
    hdrpar = max(2, (28 + 4 * len(relocs) + 15) // 16)
    total = hdrpar * 16 + len(img)
    header = struct.pack(
        "<14H", 0x5A4D, total % 512, (total + 511) // 512, len(relocs),
        hdrpar, 0, 0xFFFF, 0, 0x100, 0, 0, 0, 0x1C, 0,
    )
    header += b"".join(struct.pack("<HH", o, s) for o, s in relocs)
    return header + bytes(hdrpar * 16 - len(header)) + bytes(img)


def _img(size, code, placements):
    img = bytearray(size)
    img[: len(code)] = code
    for offset, blob in placements.items():
        img[offset : offset + len(blob)] = blob
    return img


CASES = {
    # Code before the entry point (IP=0x10), a near call back to it and
    # a far call to 0002:0000.
    "e5.exe": mz(0x60, 0x10, 0, {
        0x20: bytes.fromhex("b402cd21c3"),                    # mov ah,2 / int 21h / ret
        0x30: bytes.fromhex("e8edff" "9a00000200" "b8004ccd21"),
        0x40: bytes.fromhex("b409cd21cb"),                    # mov ah,9 / int 21h / retf
    }),
    # Wrapping header CS: FFF0:0100 is the start of the image.
    "s2.exe": mz(0x29, 0x100, 0xFFF0, {
        0x20: bytes.fromhex("eb02" "4142" "b8004ccd21"),      # jmp +2 / "AB" / exit
    }),
    # Entry in segment 2, a near call inside it and a far call to 0000:0000.
    "s3.exe": mz(0x60, 0, 2, {
        0x20: bytes.fromhex("b409cb"),
        0x40: bytes.fromhex("e80d00" "9a00000000" "b8004ccd21"),
        0x50: bytes.fromhex("c3"),
    }),
    # Far jump table: cmp/ja range check, index scaled by 4, ljmp [bx+0x40].
    "j5.exe": mz(0x120, 0, 0, {
        0x20: bytes.fromhex("83fb01" "7709" "d1e3" "d1e3" "ffaf4000" "cd20"),
        0x40: bytes.fromhex("b402cb"),
        0x50: bytes.fromhex("b409cb"),
        0x60: bytes.fromhex("00000200" "10000200"),           # 0002:0000, 0002:0010
    }),
    # Far call into segment 0x1000, where a near call and a near jump
    # wrap inside the segment (jmp 0xfff0 lands past the 128K mark).
    "s1.exe": mz(131104, 0, 0, {
        0x20: bytes.fromhex("9a10000010" "b8004ccd21"),       # lcall 1000:0010 / exit
        0x10030: bytes.fromhex("e80d00" "e9daff"),            # call +0xd / jmp 0xfff0
        0x10040: bytes.fromhex("b402cd21c3"),
        0x20010: bytes.fromhex("cb"),                         # retf at 1000:fff0
    }),
    # Jump table in DS (loaded from a relocated immediate) and a far
    # pointer table in the data.
    "r1.exe": exe(_img(0x80, bytes.fromhex(
        "b80200" "8ed8" "83fb02" "7706" "d1e3" "ffa70000" "b8004ccd21"), {
        0x20: struct.pack("<HHH", 0x30, 0x33, 0x36),
        0x30: bytes.fromhex("b261c3" "b262c3" "b263c3"),
        0x40: struct.pack("<HHHH", 0x50, 0, 0x60, 0),
        0x50: bytes.fromhex("b402cb"),
        0x60: bytes.fromhex("b409cb"),
    }), relocs=[(1, 0), (0x22, 2), (0x26, 2)]),
    # DS loaded from CS, jump table in the code segment.
    "r2.exe": exe(_img(0x60, bytes.fromhex(
        "8cc8" "8ed8" "83fb01" "7706" "d1e3" "ffa74000" "cd20"), {
        0x40: struct.pack("<HH", 0x50, 0x53),
        0x50: bytes.fromhex("b261c3" "b262c3"),
    })),
    # lcall through a far pointer in DS; the second pointer is not
    # relocated, so it stays unresolved.
    "r3.exe": exe(_img(0x80, bytes.fromhex(
        "b80200" "8ed8" "ff1e0000" "ff1e0400" "b8004ccd21"), {
        0x20: struct.pack("<HHHH", 0x50, 0, 0x60, 0),
        0x50: bytes.fromhex("b402cb"),
        0x60: bytes.fromhex("b409cb"),
    }), relocs=[(1, 0), (2, 2)]),
    # String and interrupt handler in a data segment, DS from a
    # relocated immediate.
    "c2.exe": exe(_img(0x80, bytes.fromhex(
        "b80200" "8ed8" "ba0000" "b409cd21" "ba2000" "b81c25cd21" "b8004ccd21"), {
        0x20: b"From the data$",
        0x40: bytes.fromhex("b402b22acf"),
    }), relocs=[(1, 0)]),
    # Same, but DS is never set: nothing is resolved.
    "c4.exe": exe(_img(0x80, bytes.fromhex(
        "9090909090" "ba0000" "b409cd21" "ba2000" "b81c25cd21" "b8004ccd21"), {
        0x20: b"From the data$",
        0x40: bytes.fromhex("b402b22acf"),
    })),
}

if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, blob in CASES.items():
        (out / name).write_bytes(blob)
