#!/usr/bin/env python3
"""Raw little-endian code at 0x1000 that reads DM6446 INTGEN and returns it. Usage: IMAGE.

  1000 MVK.S1  0x0010,A3
  1004 MVKH.S1 0x01c40000,A3
  1008 LDW.D1T1 *A3,A4
  100c NOP 4
  1010 B.S2 B3
  1014 NOP 5
"""

from pathlib import Path
import struct
import sys

INTGEN = 0x01C40010
WORDS = [
    0x28 | ((INTGEN & 0xFFFF) << 7) | (3 << 23),                  # MVK.S1
    0x68 | ((INTGEN >> 16) << 7) | (3 << 23),                     # MVKH.S1
    0x4 | (6 << 4) | (1 << 9) | (3 << 18) | (4 << 23),            # LDW.D1T1 *+A3[0],A4
    3 << 13,                                                      # NOP 4
    0x362 | (3 << 18),                                            # B.S2 B3
    4 << 13,                                                      # NOP 5
    0, 0,
]

if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(struct.pack(f"<{len(WORDS)}I", *WORDS))
