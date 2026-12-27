#!/usr/bin/env python3
"""Raw little-endian code at 0x1000 that reads DM6446 registers. Usage: IMAGE.

One function every 0x20 bytes, each returning the register REGISTERS names:

  1000 MVK.S1  low half,A3
  1004 MVKH.S1 high half,A3
  1008 LDW.D1T1 *A3,A4, or LDHU.D1T1 where the register is not word-aligned
  100c NOP 4
  1010 B.S2 B3
  1014 NOP 5
"""

from pathlib import Path
import struct
import sys

# SYSTEM_INTGEN, EDMA3CC_PARAM5_DST, EDMA3CC_SHADOW1_IPR, PSC_MDSTAT39, ASP_PCR, VICP_CFG_SEQDATA,
# VICP_SEQ_CTRL, VICP_VLCD_MODE (a halfword)
REGISTERS = [0x01C40010, 0x01C040AC, 0x01C02268, 0x01C4189C, 0x01E02024, 0x01CDF400,
             0x01CDFF04, 0x01CDFE02]


def words(register):
    return [
        0x28 | ((register & 0xFFFF) << 7) | (3 << 23),            # MVK.S1
        0x68 | ((register >> 16) << 7) | (3 << 23),               # MVKH.S1
        0x4 | ((0 if register & 2 else 6) << 4) | (1 << 9) | (3 << 18) | (4 << 23),   # LDHU or LDW *+A3[0],A4
        3 << 13,                                                  # NOP 4
        0x362 | (3 << 18),                                        # B.S2 B3
        4 << 13,                                                  # NOP 5
        0, 0,
    ]


if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(b"".join(struct.pack("<8I", *words(register)) for register in REGISTERS))
