#!/usr/bin/env python3
"""Execute loop-buffer loops shown as ordinary loops. Usage: IMAGE CASES.tsv [be].

The buffer starts an iteration every II cycles (SPRUFE8B chapter 7): SPLOOP runs ILC of
them, SPLOOPD one more when II is 4 or longer, and SPLOOPW runs until its predicate, read
three cycles before a stage boundary, is false. That boundary drops the iterations that
have not finished. Slots, rows and encoders are those of parallel-inputs.py, and expected
values follow from the cycle counts by hand. Rows with no steps are decompiled instead,
and the rows named "unmoved-" must keep the plain p-code.
"""

from pathlib import Path
import runpy
import sys

shared = runpy.run_path(str(Path(__file__).with_name("parallel-inputs.py")))
A, B, A1, RETURN, LDW, DATA, POST = (shared[name] for name in (
    "A", "B", "A1", "RETURN", "LDW", "DATA", "POST_INCREMENT"))
mv, addk, mvk, memory, packet, alu = (shared[name] for name in ("mv", "addk", "mvk", "memory", "packet", "alu"))
MASK_S1 = 4
MVC_B4_ILC = 13 << 23 | 4 << 18 | 0x3A2
SPKERNEL = 0x34000


def start(low, ii, guard=0):                       # Figures H-3 and H-4
    return guard | ii - 1 << 23 | low


def sploop(ii): return start(0x38000, ii)
def sploopd(ii): return start(0x3A000, ii)
def sploopw(ii): return start(0x3E000, ii, A1)
def spmask(units): return units << 18 | 0x30000
def nop(cycles): return cycles - 1 << 13
def add(src1, src2, dst): return alu(0x03 << 5 | 0x18, src1, src2, dst)


NEXT_WORD = memory(LDW, A + 4, A + 5, POST, 1)
SUM = [NEXT_WORD, nop(4)] + packet(SPKERNEL, add(A + 5, A + 6, A + 6))
# Results still land for a few cycles after SPKERNEL; the return waits for them.
RETURN_A6 = [nop(6), RETURN[0], mv(A + 6, A + 4), nop(4)]
# The load of the next iteration has run when the loop stops, and the count has not.
WORDS = [nop(2), NEXT_WORD, nop(4), mv(A + 5, A + 1), nop(3)] + packet(SPKERNEL, addk(1, A + 6, A + 6))

# name, code, steps, offset reached, inputs, expected registers
CASES = [
    ("counted", [sploop(1)] + SUM + RETURN_A6, 1 + 2 * 4, 20, f"ILC=2,A4={DATA:x},A6=0",
     f"ILC=0,A4={DATA + 8:x},A6=6688aacc"),
    ("counted-zero", [sploop(1)] + SUM + RETURN_A6, 1, 20, f"ILC=0,A4={DATA:x},A6=5", f"ILC=0,A4={DATA:x},A6=5"),
    ("delayed", [sploopd(4), add(A + 5, A + 6, A + 6), nop(2), SPKERNEL] + RETURN_A6, 1 + 3 * 3, 16,
     "ILC=2,A5=7,A6=1", "ILC=0,A6=16"),
    ("while", [mvk(1, A + 1), sploopw(6)] + WORDS + RETURN_A6, 2 + 3 * 7 + 2, 36,
     f"ILC=9,A1=0,A4={DATA:x},A6=0", f"ILC=9,A1=0,A4={DATA + 16:x},A6=3"),
    ("while-c", [mvk(0, A + 6), mvk(1, A + 1), sploopw(6)] + WORDS + RETURN_A6, 0, 0, "A4=0", "A4=0"),
    # The buffer runs the setup once although it stands in the body.
    ("setup-c", [MVC_B4_ILC, nop(4), sploopd(2)] + packet(spmask(MASK_S1), mvk(0, A + 6), NEXT_WORD) +
     [nop(4)] + packet(SPKERNEL, add(A + 5, A + 6, A + 6)) + RETURN_A6, 0, 0, "A4=0", "A4=0"),
    # Each sum uses the word that the next iteration loaded.
    ("unmoved-overlap", [sploop(1), NEXT_WORD, nop(5)] + packet(SPKERNEL, add(A + 5, A + 6, A + 6)) + RETURN_A6,
     0, 0, "A4=0", "A4=0"),
    # Nothing shows that the first test holds, and then the buffer finishes that iteration.
    ("unmoved-first-test", [sploopw(6)] + WORDS + RETURN_A6, 0, 0, "A4=0", "A4=0"),
]


if __name__ == "__main__":
    image, rows = shared["build"]("be" in sys.argv[3:], [case + ("",) for case in CASES])
    Path(sys.argv[1]).write_bytes(image)
    Path(sys.argv[2]).write_text("".join("\t".join(row) + "\n" for row in rows))
