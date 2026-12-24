#!/usr/bin/env python3
"""A DSP and an ARM program that pass buffers through DSPLink. Usage: IMAGE ARM.bin SYMBOLS.tsv [be].

Written for this test; no TI or third-party code. The DSP image loads at 0x1000. The ARM image
has code for 0x8000 and, from CODE_SIZE on, data for 0x9000: a LINKCFG_MemEntry table as in
DSPLink's linkcfgdefs.h. Symbol rows: core, name, address. Every library function is a bare return.

DSP: create() opens input stream 0 and output stream 1 and keeps the handles in a structure;
execute() loads them again. SIO_issue on the input stream and SIO_reclaim on the output stream
only swap empty buffers, so they are not handoffs. execute() and double() both read and write the buffer. direct() writes to stream 2, which it opens itself.
ARM: main() fills one word of the buffer itself, fill() another, and drain() reads it. Channel 0 out, 1 and 2 back, and channel 5, which the DSP never opens.
"""

from pathlib import Path
import runpy
import struct
import sys

shared = runpy.run_path(str(Path(__file__).with_name("parallel-inputs.py")))
A, B, NOP5, LDW, STW = (shared[name] for name in ("A", "B", "NOP5", "LDW", "STW"))
mv, mvk, addk, memory = (shared[name] for name in ("mv", "mvk", "addk", "memory"))
DSP, ARM, ARM_DATA, CODE_SIZE = 0x1000, 0x8000, 0x9000, 0x200
NAMES, DSP_SIZE = 0x1800, 0x900

DSP_AT = {"_c_int00": 0x1000, "create": 0x1040, "execute": 0x10C0, "direct": 0x1200, "double": 0x1300}
DSP_AT |= {name: 0x1400 + 0x20 * i for i, name in enumerate(
    ("_SIO_create", "_SIO_issue", "_SIO_reclaim", "_SIO_put"))}
ARM_AT = {"arm_main": 0x8000, "PROC_start": 0x8100, "CHNL_issue": 0x8110, "CHNL_reclaim": 0x8120,
          "setup": 0x8140, "fill": 0x8160, "drain": 0x8180}
IO_REQUEST, BUFFER = 0x9100, 0x9110           # ChannelIOInfo, and the variable that keeps its buffer


def call(name):
    return lambda at: 0x10000012 | ((DSP_AT[name] - (at & ~31)) >> 2 & 0x1FFFFF) << 7     # CALLP .S2 name,B3


def leave(register):
    return [0x362 | (register & 31) << 18, NOP5]              # B .S2 register; NOP 5


def mode(value):
    return [mvk(value, B + 4)]


KEEP_RETURN = [mv(B + 3, B + 11)]
DSP_CODE = {
    "_c_int00": leave(B + 3),
    "create": KEEP_RETURN + [mv(A + 4, A + 10),
                             mvk(NAMES, A + 4), *mode(0), call("_SIO_create"), memory(STW, A + 10, A + 4),
                             mvk(NAMES + 0x20, A + 4), *mode(1), call("_SIO_create"),
                             memory(STW, A + 10, A + 4, offset=1)] + leave(B + 11),
    # The buffer pointer sits in field 2 and, after the first reclaim, in a local variable.
    "execute": KEEP_RETURN + [mv(A + 4, A + 10), addk(-16, B + 15, B + 15),
                              memory(LDW, A + 10, B + 4, offset=2), memory(LDW, A + 10, A + 4), NOP5, call("_SIO_issue"),
                              memory(LDW, A + 10, A + 4), addk(8, B + 15, B + 4), NOP5, call("_SIO_reclaim"),
                              memory(LDW, B + 15, A + 5, offset=2), NOP5,
                              memory(LDW, A + 5, A + 6, offset=1), NOP5,                  # read
                              memory(STW, A + 5, A + 6),                                  # fill
                              mv(A + 5, A + 4), call("double"),
                              memory(LDW, B + 15, B + 4, offset=2), memory(LDW, A + 10, A + 4, offset=1), NOP5, call("_SIO_issue"),
                              memory(LDW, A + 10, A + 4, offset=1), addk(8, B + 15, B + 4), NOP5, call("_SIO_reclaim"),
                              addk(8, B + 15, B + 15), addk(8, B + 15, B + 15)] + leave(B + 11),
    "double": [memory(LDW, A + 4, A + 5, offset=2), NOP5, addk(1, A + 5, A + 5),
               memory(STW, A + 4, A + 5, offset=2)] + leave(B + 3),
    "direct": KEEP_RETURN + [mvk(NAMES + 0x40, A + 4), *mode(1), call("_SIO_create"),
                             mv(A + 4, A + 10), mv(A + 10, A + 4), call("_SIO_put")] + leave(B + 11),
}


def arm_bl(name):
    return lambda at: 0xEB000000 | (ARM_AT[name] - at - 8) >> 2 & 0xFFFFFF


def ldr(register, pool):                                       # LDR register,[pc,#pool]
    return lambda at: 0xE59F0000 | register << 12 | pool - at - 8


POOL = 0x80F8
IO = {"CHNL_issue": [ldr(2, POOL)], "CHNL_reclaim": [0xE3E02000, ldr(3, POOL)]}       # r2 = -1 waits forever


def arm_channel(name, channel):
    return [0xE3A00000, 0xE3A01000 | channel, *IO[name], arm_bl(name)]   # MOV r0,#0; MOV r1,#channel; BL name


BX_LR = 0xE12FFF1E
ARM_CODE = {
    "arm_main": [0xE92D4010, 0xE3A00000, arm_bl("PROC_start"),
                 ldr(3, POOL), 0xE5933000, 0xE5830000,         # LDR r3,[r3]; STR r0,[r3]: fill the buffer
                 *arm_channel("CHNL_issue", 0), *arm_channel("CHNL_reclaim", 0), *arm_channel("CHNL_issue", 1),
                 *arm_channel("CHNL_reclaim", 1), *arm_channel("CHNL_reclaim", 2), *arm_channel("CHNL_issue", 5),
                 0xE8BD8010],                                  # PUSH {r4,lr} ... POP {r4,pc}
    # setup() copies the pointer into the request; fill() uses the original and drain() the copy.
    "setup": [ldr(3, 0x8154), 0xE5933000, ldr(2, 0x8158), 0xE5823000, BX_LR, BUFFER, IO_REQUEST],
    "fill": [ldr(3, 0x8170), 0xE5933000, 0xE5830004, BX_LR, BUFFER],               # STR r0,[r3,#4]
    "drain": [ldr(3, 0x8190), 0xE5933000, 0xE5930008, BX_LR, IO_REQUEST],          # LDR r0,[r3,#8]
}
# name, ARM physical, DSP virtual, ARM virtual, size, shared
MEMORY = [("RESETCTRL", 0x87E00000, 0x87E00000, 0xFFFFFFFF, 0x80, 1),
          ("DDR2", 0x87E00080, 0x87E00080, 0xFFFFFFFF, 0xFFF80, 1),
          ("DSPIRAM", 0x5C7F8000, 0x107F8000, 0xFFFFFFFF, 0x10000, 1)]


def place(image, order, base, at, words):
    for i, word in enumerate(words):
        address = at + 4 * i
        struct.pack_into(order + "I", image, address - base, word(address) if callable(word) else word)


def build(big):
    order = ">" if big else "<"
    dsp = bytearray(DSP_SIZE)
    for name, at in DSP_AT.items():
        place(dsp, order, DSP, at, DSP_CODE.get(name, leave(B + 3)))
    for channel in range(3):
        text = b"/dio_dsplink%d" % channel
        start = NAMES - DSP + 0x20 * channel
        dsp[start:start + len(text)] = text
    arm = bytearray(CODE_SIZE)
    struct.pack_into(order + "I", arm, POOL - ARM, IO_REQUEST)
    for name, at in ARM_AT.items():
        place(arm, order, ARM, at, ARM_CODE.get(name, [BX_LR]))
    arm += bytes(0x10)                                         # the table need not start the block
    for index, (name, *fields) in enumerate(MEMORY):
        arm += struct.pack(order + "I32s5I", index, name.encode(), *fields)
    arm += bytes(CODE_SIZE + 0x200 - len(arm))
    return dsp, arm


if __name__ == "__main__":
    images = build("be" in sys.argv[4:])
    for path, image in zip(sys.argv[1:], images):
        Path(path).write_bytes(image)
    rows = [("dsp", *item) for item in DSP_AT.items()] + [("arm", *item) for item in ARM_AT.items()]
    Path(sys.argv[3]).write_text("".join(f"{core}\t{name}\t{at:x}\n" for core, name, at in rows))
