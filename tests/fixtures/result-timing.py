#!/usr/bin/env python3
"""Execute code that uses a register while a load or multiply is still due to write it.

Usage: IMAGE CASES.tsv [be]. A load writes in E5, a 16x16 multiply in E2 and MPYLI in E4
(SPRUFE8B 4.2), so instructions issued before then read, or replace, the old value. Slots,
rows and encoders are those of parallel-inputs.py, and expected values again follow from
the cycle counts by hand. The rows named "unmoved-" must keep the plain p-code.
"""

from pathlib import Path
import runpy
import sys

shared = runpy.run_path(str(Path(__file__).with_name("parallel-inputs.py")))
A, B, A1, NOT_A1, RETURN, NOP5, LDW, DATA = (shared[name] for name in (
    "A", "B", "A1", "NOT_A1", "RETURN", "NOP5", "LDW", "DATA"))
mv, addk, sub, mvk, memory, packet = (shared[name] for name in ("mv", "addk", "sub", "mvk", "memory", "packet"))

OLD, WORD0, WORD1 = "44", "11223344", "55667788"
LOAD = memory(LDW, A + 8, A + 4)
LOAD_PAIR = memory(LDW, A + 8, A + 4, pair=1)      # LDDW is LDW with the r bit
INPUTS = f"A4={OLD},A5=55,A8={DATA:x}"


def nop(cycles):
    return cycles - 1 << 13


def multiply(low, src1, src2, dst):                # .M1, both operands from file A
    return dst << 23 | src2 << 18 | src1 << 13 | low


MPY, MPYLI = 0x19 << 7, 0x15 << 6 | 0xC << 2       # Figures E-1 and E-2


def branch(offset, guard=0):                       # B.S1, from the fetch packet's start
    return guard | (offset >> 2 & 0x1FFFFF) << 7 | 0x10


# name, code, steps, offset reached, inputs, expected registers
CASES = [
    ("early-read", [memory(LDW, A + 4, A + 4), addk(4, A + 4, A + 5), nop(3), RETURN[0], sub(A + 4, A + 5, A + 4), nop(4)],
     3, 12, f"A4={DATA:x}", f"A4={WORD0},A5={DATA + 4:x}"),
    ("last-old-read", [LOAD, nop(3), mv(A + 4, A + 6), mv(A + 4, A + 7)] + RETURN,
     4, 16, INPUTS, f"A6={OLD},A7={WORD0}"),
    ("overwritten", [LOAD, mvk(7, A + 4), mv(A + 4, A + 5), nop(2), mv(A + 4, A + 6)] + RETURN,
     5, 20, INPUTS, f"A5=7,A6={WORD0},A4={WORD0}"),
    ("default-kept", [A1 | LOAD, mvk(7, A + 4), nop(3), mv(A + 4, A + 6)] + RETURN,
     4, 16, INPUTS + ",A1=0", "A4=7,A6=7"),
    ("default-replaced", [A1 | LOAD, mvk(7, A + 4), nop(3), mv(A + 4, A + 6)] + RETURN,
     4, 16, INPUTS + ",A1=1", f"A4={WORD0},A6={WORD0}"),
    ("opposite-first", [A1 | LOAD, mvk(7, A + 4, NOT_A1), mv(A + 4, A + 5), nop(2), mv(A + 4, A + 6)] + RETURN,
     5, 20, INPUTS + ",A1=1", f"A5={OLD},A6={WORD0}"),
    ("opposite-second", [A1 | LOAD, mvk(7, A + 4, NOT_A1), mv(A + 4, A + 5), nop(2), mv(A + 4, A + 6)] + RETURN,
     5, 20, INPUTS + ",A1=0", "A5=7,A6=7"),
    ("pair", [LOAD_PAIR, mv(A + 4, A + 6), mv(A + 5, A + 7), nop(2), mv(A + 4, A + 9), mv(A + 5, A + 10)] + RETURN,
     6, 24, INPUTS, f"A6={OLD},A7=55,A9={WORD0},A10={WORD1}"),
    # One instruction needs both old values, but it can land only one result.
    ("two-loads", [LOAD, memory(LDW, A + 8, A + 5, offset=1), sub(A + 5, A + 4, A + 6), nop(3), sub(A + 5, A + 4, A + 7)] + RETURN,
     5, 20, INPUTS, f"A6=11,A7={0x55667788 - 0x11223344:x}"),
    ("same-packet", packet(LOAD, mv(A + 4, A + 6)) + [mv(A + 4, A + 7), nop(3), mv(A + 4, A + 9)] + RETURN,
     5, 20, INPUTS, f"A6={OLD},A7={OLD},A9={WORD0}"),
    ("parallel-write", packet(LOAD, mvk(7, A + 4)) + [mv(A + 4, A + 6), nop(3), mv(A + 4, A + 7)] + RETURN,
     5, 20, INPUTS, f"A6=7,A7={WORD0}"),
    # Decompiled, not stepped: Ghidra's emulator reads delay slots with the branch's context.
    ("branch-window", [memory(LDW, A + 4, A + 4), branch(0x20), mv(A + 4, A + 5), nop(2), mv(A + 4, A + 6), nop(1), 0,
                       RETURN[0], sub(A + 6, A + 5, A + 4), nop(4)],
     0, 0, f"A4={DATA:x}", f"A4={DATA:x}"),
    ("multiply", [multiply(MPY, 4, 5, 6), mv(A + 6, A + 7), mv(A + 6, A + 9)] + RETURN,
     3, 12, "A4=3,A5=5,A6=66", "A6=f,A7=66,A9=f"),
    ("multiply-long", [multiply(MPYLI, 4, 5, 6), nop(2), mv(A + 6, A + 9), mv(A + 6, A + 10)] + RETURN,
     4, 16, "A4=3,A5=5,A6=66,A7=77", "A6=f,A7=0,A9=66,A10=f"),
    # The value has landed for a jump to the read, but not for the fall-through.
    ("unmoved-join", [LOAD, mv(A + 4, A + 6), branch(4, A1), NOP5] + RETURN,
     1, 4, INPUTS, f"A4={WORD0}"),
    ("unmoved-late-read", [LOAD, nop(4), mv(A + 4, A + 6)] + RETURN,
     3, 12, INPUTS, f"A4={WORD0},A6={WORD0}"),
]


def cases(be):
    for name, code, steps, reached, inputs, registers in CASES:
        if be and name == "pair":                  # the odd register is the first word
            registers = registers.replace(WORD0, "x").replace(WORD1, WORD0).replace("x", WORD1)
        yield name, code, steps, reached, inputs, registers, ""


if __name__ == "__main__":
    big = "be" in sys.argv[3:]
    image, rows = shared["build"](big, list(cases(big)))
    Path(sys.argv[1]).write_bytes(image)
    Path(sys.argv[2]).write_text("".join("\t".join(row) + "\n" for row in rows))
