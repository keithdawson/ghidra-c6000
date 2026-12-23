#!/usr/bin/env python3
"""Relocatable TI COFF2 object (SPRAAO8) for target id 0x0099. Usage: IMAGE [be].

Every section starts at 0, so Ghidra places them. Each field already holds its value for
the assembled layout, as TI's assembler leaves it. C6000CoffObjectTest.java lists what each
field must hold afterwards.
"""

from pathlib import Path
import struct
import sys

F_LITTLE, F_BIG = 0x100, 0x200
BSS, CINIT, TEXT, TEXT2 = 1, 2, 3, 4
C_EXT = 2
SYMBOLS = [("_var", 8, BSS), ("_bytes", 0x12, BSS), ("_start", 0, TEXT), ("_helper", 0x60, TEXT),
           ("_far", 0, TEXT2), ("_ext", 0, 0), ("$bss", 0, 0)]
INDEX = {name: i for i, (name, _, _) in enumerate(SYMBOLS)}
SELF = -1

LONG, WORD, BYTE = 0x11, 0x10, 0x0F
BASE, PCR21, PCR10, LO16, HI16, S16, PCR7, PCR12 = 0x50, 0x52, 0x53, 0x54, 0x55, 0x57, 0x70, 0x71
ALIGN = 0x76
SUB, SR, AND, USTFLD, SSTFLD, PUSH, PUSHUK, XSTFLD = (
    0x4001, 0x4006, 0x4009, 0x400F, 0x4010, 0x4011, 0x4013, 0x4016)
MVK_FIELD = 32 << 16 | 16 << 8 | 7  # container bits, field bits, lowest bit

B, MVK, MVKH, NOP5 = 0x10, 0x28, 0x68, 4 << 13
LDW_B14, LDB_B14 = 0x6E, 0x2E
BDEC, BNOP, ADDKPC = 0x1022, 0x122, 0x162
B_B3 = 0x362 | (3 << 18)

# offset -> (word, [(type, symbol or constant, extended field)])
CODE = {
    0x00: (B, [(ALIGN, SELF, 32), (PCR21, "_ext", 0)]),
    0x04: (MVK | 8 << 7, [(LO16, "_var", 0)]),
    0x08: (MVKH, [(HI16, "_var", 8)]),
    0x0C: (LDW_B14 | 2 << 8 | 4 << 23, [(BASE, "_var", 0)]),
    0x10: (LDB_B14 | 0x12 << 8 | 5 << 23, [(BASE, "_bytes", 0)]),
    0x14: (MVK, [(PUSH, "_ext", 0), (PUSHUK, 0xFFFF, 0), (AND, 0, 0), (USTFLD, MVK_FIELD, 0)]),
    0x18: (MVKH, [(PUSH, "_ext", 0), (PUSHUK, 16, 0), (SR, 0, 0), (USTFLD, MVK_FIELD, 0)]),
    0x1C: (MVK | 8 << 7, [(S16, "_var", 0)]),
    # In the second fetch packet an undefined target starts at minus one packet.
    0x20: (B | (-8 & 0x1FFFFF) << 7, [(PCR21, "_ext", 0)]),
    0x24: (MVK, [(LO16, "$bss", 0)]),
    0x28: (BDEC | (-8 & 0x3FF) << 13 | 2 << 23, [(PCR10, "_far", 0)]),
    0x2C: (ADDKPC | (-8 & 0x7F) << 16 | 3 << 23, [(PCR7, "_far", 0)]),
    0x30: (BNOP | (-8 & 0xFFF) << 16, [(PCR12, "_far", 0)]),
    # _far + 0xfffc: the low half carries into the high one.
    0x34: (MVKH, [(HI16, "_far", 0xFFFC)]),
    0x38: (MVK | 0xFFFC << 7, [(LO16, "_far", 0)]),
    0x3C: (NOP5, []),
    0x60: (B_B3, []),
    0x64: (NOP5, []),
}
CODE2 = {
    0x00: (B_B3, []),
    0x04: (NOP5, []),
    # A compact header, all slots 32-bit: BNOP displacements count halfwords.
    0x08: (BNOP, [(PCR12, "_start", 0)]),
    0x1C: (0xE0000000, []),
}


def build(be):
    e = ">" if be else "<"

    def code(words, size):
        data, relocations = bytearray(size), []
        for offset, (word, entries) in words.items():
            struct.pack_into(e + "I", data, offset, word)
            relocations += [(offset, *entry) for entry in entries]
        return data, relocations

    # Data: _var+4; this section+4; _start; 16-bit _far+2, then _helper-_start; a byte that cannot hold _var.
    cinit = struct.pack(e + "IIIHHBxxx", 12, 4, 0, 2, 0, 8)
    cinit_relocations = [
        (0x00, LONG, "_var", 0), (0x04, LONG, SELF, 0),
        (0x08, PUSH, "_start", 0), (0x08, XSTFLD, 32 << 16 | 32 << 8, 0),
        (0x0C, WORD, "_far", 0),
        (0x0E, PUSH, "_helper", 0), (0x0E, PUSH, "_start", 0), (0x0E, SUB, 0, 0),
        (0x0E, SSTFLD, 16 << 16 | 16 << 8, 0),
        (0x10, BYTE, "_var", 0),
    ]
    sections = [(b".bss", 0x80, 0x40, None, []), (b".cinit", 0x340, len(cinit), cinit, cinit_relocations),
                (b".text", 0x520, 0x80, *code(CODE, 0x80)), (b".text2", 0x520, 0x20, *code(CODE2, 0x20))]

    position = 22 + 48 * len(sections)
    headers, body = b"", b""
    for name, flags, size, data, relocations in sections:
        raw = position if data else 0
        position += len(data or b"")
        table = position if relocations else 0
        body += bytes(data or b"")
        for offset, kind, target, extended in relocations:
            target = INDEX[target] if isinstance(target, str) else target
            body += struct.pack(e + "IIHH", offset, target & 0xFFFFFFFF, extended, kind)
            position += 12
        headers += name.ljust(8, b"\0") + struct.pack(e + "9I2H", 0, 0, size, raw, table, 0,
                                                      len(relocations), 0, flags, 0, 0)
    header = struct.pack(e + "HHIIIHHH", 0xC2, len(sections), 0, position, len(SYMBOLS), 0,
                         F_BIG if be else F_LITTLE, 0x99)
    symbols = b"".join(struct.pack(e + "8sIhHBB", name.encode(), value, section, 0, C_EXT, 0)
                       for name, value, section in SYMBOLS)
    return header + headers + body + symbols + struct.pack(e + "I", 4)


if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(build("be" in sys.argv[2:]))
