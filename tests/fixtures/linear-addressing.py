#!/usr/bin/env python3
"""Functions whose post-increment through A4 is linear unless AMR says otherwise.

Usage: IMAGE CASES.tsv [be]. TI's calling convention has AMR at 0, linear addressing, at
every call and return (SPRUI04 8.4). Slots, rows and encoders are those of
parallel-inputs.py; every row is decompiled, so none has steps.
"""

from pathlib import Path
import runpy
import sys

shared = runpy.run_path(str(Path(__file__).with_name("parallel-inputs.py")))
A, B, RETURN, LDW, POST, SLOT = (shared[name] for name in (
    "A", "B", "RETURN", "LDW", "POST_INCREMENT", "SLOT"))
mv, memory = shared["mv"], shared["memory"]
MVC_AMR_B5 = 5 << 23 | 0x3E2                       # MVC.S2 AMR,B5; AMR is crlo 0
CALLP = 1 << 28 | 0x12                             # CALLP.S2, displacement in words
STEP = [memory(LDW, A + 4, A + 5, POST, 1), 4 << 13]

# name, code
CASES = [
    ("plain", STEP + RETURN),
    ("reads-amr", [MVC_AMR_B5] + STEP + RETURN),
    # Addressing is still linear after the call to "plain", two slots back.
    ("after-call", [mv(B + 3, A + 11), mv(A + 4, A + 10), CALLP | (-2 * SLOT // 4 & 0x1FFFFF) << 7,
                    mv(A + 10, A + 4)] + STEP + [mv(A + 11, B + 3)] + RETURN),
    ("user-value", STEP + RETURN),
]


if __name__ == "__main__":
    image, rows = shared["build"]("be" in sys.argv[3:], [
        (name, code, 0, 0, "A4=0", "A4=0", "") for name, code in CASES])
    Path(sys.argv[1]).write_bytes(image)
    Path(sys.argv[2]).write_text("".join("\t".join(row) + "\n" for row in rows))
