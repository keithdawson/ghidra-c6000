# Status and known limitations

The extension provides instruction decode, p-code and C6000-specific analysis. Its
models have different timing and execution guarantees. Use the
[verification guide](verification.md) to check the behaviors you depend on.

## Release 1.1.1: decompilation and round trips

Normal Ghidra decompilation can consume an explicitly reviewed complete closed-call
schedule through `enableClosedCalls`. This is an opt-in function-level capability.
Installing the extension, importing an image or migrating its language version does
not create entry proofs or activate schedules across the image. Default instruction
lifting delays a load or multiply result only on straight paths, as described
[below](#packet-timing-and-control-flow).

The call model accepts one to sixteen sequential nonrecursive leaf calls, including
repeated callees, proved register destinations, split return links and supported
callee branches/ordinary counter loops. Nested calls, arbitrary function pointers,
return links restored through memory, general caller branches and software loops
inside closed-call traces remain refused. Helpers retain separate database owners,
but the recovered C may inline their effects rather than preserve call expressions.
A callee cannot independently enable another schedule inside the root trace.

Normal activation requires a complete caller return, exact declared caller ownership,
no unowned spans and explicit drained-entry/incoming-hazard assumptions. Calls do not
flush the pipeline. Pending effects at the final return still need a supported
observation contract; closed-call and post-return store-tail contracts cannot be
combined. Changed source bytes, plans, ownership, context or references invalidate
the binding and require renewed review. Schedule limits are 4,096 states and one
million p-code operations; closed-call windows are bounded to 4 KiB each.

The `bitstream_flush` round trip matched 1,056 tested LE boundary/random/AMR cases
with TI compilation and compression enabled. It is evidence for that function and
corpus, not whole-image recovery, identical machine bytes, exhaustive semantic
equivalence or hardware validation. The emitted C still contains low-level AMR
expressions and signed arithmetic; matching the selected TI output does not establish
portable-C overflow safety. See the [experiment report](multi-call-roundtrip.md).

## Processor families

**C67x selection currently controls cross-path stalls.** Select `c67x` or
`c67x-analysis` explicitly for C67x/C67x+ exact schedules; `default` and `analysis`
retain C64x/C674x cross-path timing. All variants use the shared C674x-superset
decoder, without per-device ISA legality filtering. In particular, TSCL/TSCH MVC
reads still decode on C67x selections, and C67x's one-cross-path-reader resource
limit is not newly checked. See [processor timing selection](pipeline-schedules.md#processor-timing-selection).

**C66x-specific instruction coverage is a known gap.** There is no C66x language
variant. C66x code using common C674x instructions can decode with the existing
superset, but C66x additions such as wide SIMD, complex/matrix operations and
fast floating-point opcodes are not implemented as a C66x ISA. A successful decode
of shared instructions does not establish C66x support. Future coverage should
use [TI SPRUGH7](https://www.ti.com/lit/ug/sprugh7/sprugh7.pdf) with independent
encoding, semantics and timing fixtures. C66x retains the cross-path stall
(SPRUGH7 3.8.5), so a future C66x profile must not inherit C67x's stall exemption.

## Decode and analysis

**Existing call overrides need review.** Updated recognition applies when the call
analyzer classifies a branch. It does not automatically remove existing manual
or previously inferred call overrides. For an image already affected by a false
call or target, use a fresh import or review and clear the suspect flow override
and analysis-generated references before rerunning analysis.

**Resource checks are bounded.** Exact schedules reject functional-unit and T1/T2
memory-transfer conflicts within an execute packet, even under complementary or
known-false predicates. These checks do not establish complete device-specific
resource legality; the C67x cross-path-reader limit remains unmodeled.

**Coverage is not exhaustive.** Decode covers the documented full32 opcode maps and
supported compact formats, including legacy MVC and C64x+ LL/SL/CMTL. Unknown encodings
remain undefined. A successful sample or corpus run does not establish coverage of every
architectural encoding.

**Compact decode needs packet context.** The packet analyzer normally primes it before
disassembly. Tools that bypass auto-analysis must call `C6000PacketContext.prime` before
decoding compact slots. The `noflow` context fields prevent one instruction's header
parameters from leaking into another; see
[compact packet internals](internals.md#compact-16-bit-fetch-packets).

**Big-endian compact slots decode from context.** Each word's first compact instruction
is its 16 LSBs (SPRUFE8B 3.10.2.3, Table 3-16), at byte offset +2 in big-endian memory,
so the primed context carries each slot's halfword (issue #31). The listing's bytes
column still shows the memory at the slot's own address, which is the word's other
instruction. Ghidra's generic delay-slot depth for a big-endian compact branch can read
0; the delay-slot marks, fallthrough and p-code come from each slot's own context.

**Constant propagation is bounded.** Each walk is limited to 512 bytes to bound memory
use. A register-built target carried across a longer span, loaded from memory or
supplied by another routine may remain unresolved. Raw imports also need an explicit
entry before code discovery can begin.

**Some hand-written TI labels still start functions.** In a TI ELF, a local label in
hand-written assembly has the same symbol type, size and binding as a C static function.
`C6000 Local Code Labels` turns it back into a label only when reached code falls into it
or a conditional branch reaches it and nothing calls it. A label reached only by an
unconditional `B` stays a function, because the `B` may be a tail call to a static
function; so does a static function reached by a conditional tail call, or one that code
falls into.

## Packet timing and control flow

| Model | Supported behavior | Boundary |
|---|---|---|
| Default instruction p-code | Instruction effects and proved native B/BNOP/BDEC/BPOS/CALLP delay windows. | Parallel instructions read the packet's prior register values, and code after a load or multiply reads the old value until the result lands, except as listed below. |
| [Exact packet schedules](pipeline-schedules.md) | Supported parallel reads, pending branches and register/memory/status phases through E10; normal software loops. | Reviewed drained entry and incoming E1 hazards; only unchanged recorded contracts activate automatically. Unsupported or stale contracts are refused. |
| [Loop replay](software-loop-conformance.md) | Buffer issue order, masks, loop counters and supported drain/restart behavior. | Does not execute instruction p-code, retire writes or enter interrupt handlers. |
| Closed-call schedules | Pending effects through explicitly proved caller/callee boundaries; normal decompiler injection for complete reviewed callers. | Sequential leaf calls and pinned ownership/entry assumptions; explicit activation only. |
| Read-only caller continuations | Pending effects through explicit immutable caller windows. | Bounded plans and entry proofs; not automatically installed as callee-only schedules. |

Default p-code still shows a parallel result too early when:

* the reader needs two prior registers that are not an even/odd pair;
* a register branch's target is overwritten in the branch's own packet;
* a predicated instruction reads and overwrites a register that another instruction of
  the packet writes, unless their predicates are opposite;
* the value is in a control register or in memory, such as a load parallel with a store
  to the same address.

`C6000 Result Timing` delays a load or multiply result when a later instruction still uses
the register's old value (SPRUFE8B 4.2). It covers functions, along one straight path from
the load or multiply. The result still shows at once, so code may use it too early, when:

* it is still pending at a branch's target, at an address other flow reaches, or at the end
  of a software loop's body, as in loops that load the next iteration's value before
  branching back;
* it lands in the same cycle as another write of the register, or a double-precision
  operand or result spans the landing cycle;
* a load parallel with a default value for its register keeps its result, but an
  instruction in between reads the default;
* each instruction that could show it already shows another result or uses a prior value,
  or two results that need the hidden "did it run" flag overlap;
* it comes from `SSHVL` or `SSHVR`, whose latency is not confirmed.

`C6000 Hardware Loops` shows a loop-buffer loop inside a function as an ordinary loop only
where it proves that both compute the same registers (SPRUFE8B chapter 7). Otherwise the
C shows the body once and does not repeat it, when:

* it is a nested loop that reloads the buffer (`SPKERNELR`, `SPMASKR` or a predicated
  `SPLOOP` or `SPLOOPD`), or its body uses `ILC`, branches or idles;
* an instruction uses a value that an overlapping iteration, or code after the loop,
  replaces earlier or later than whole iterations in order would;
* it is a `SPLOOPW` whose iterations overlap and the code before it does not visibly set
  the predicate to a value that continues, because the buffer finishes the first iteration
  even when its first test fails;
* the instructions that would carry the loop's branches already show a prior value or a
  delayed result.

The proof covers registers, not memory. It assumes that loads and stores of different
iterations, and the setup's, may be reordered as the buffer does, which a compiler does
only after it has shown them independent. Hand-written code that relies on the overlap can
differ. The masked setup runs through decompiler injection, so p-code emulation of such a
loop stops at `c6000_loop_setup`.

An unpredicated load or multiply parallel with a single-cycle write of the same register
then keeps only the single-cycle value. Programs analysed before these models were added
keep their old p-code: import the file again to use them.

Native delay recovery remains conservative for nested transfers and register-target
predicated branches that are not calls: those transfer before their delay slots. A loop
that issues a new branch before the last one lands, such as a software-pipelined
one-cycle loop, therefore appears without the end of its body. Ghidra's stock instruction-step
emulator can fail on mixed-width delay windows; direct listing p-code execution and
native decompilation have separate checks. A native window that a jump from outside
enters decompiles correctly with an "overlaps instruction" warning, but Ghidra 12.2
abandons a function after four such overlaps; the `C6000 Entered Delay Windows`
analyzer then releases only the windows the decompiler names (bookmarked), and those
branches lift their slots after the transfer (issue #52). Ghidra measures a delay window
by re-parsing its slots with the branch's context (Ghidra
[#10242](https://github.com/NationalSecurityAgency/ghidra/issues/10242)): delay-window
recovery corrects conditional jumps' fall-throughs and function bodies, but selecting
code across such a window and disassembling it, or re-disassembling a whole program, can
skip the instruction after it.

Trace and activation contracts are documented for
[closed calls](closed-call-traces.md),
[caller continuations](caller-continuation-traces.md) and
[strict caller/store tails](caller-tail-traces.md). A function boundary or ABI prototype
does not establish an empty incoming pipeline.

## Memory and addressing

**Aligned LDW requires a word-aligned address.** Its p-code clears the low two address
bits so a propagated misaligned value cannot form an invalid four-byte RAM range in the
decompiler. Actual hardware behavior outside the documented alignment requirement is not
established by this model.

**AMR effects are modeled at instruction level.** Eligible A4–A7/B4–B7 bases wrap
through BK0/BK1, including bytewise wrapping of nonaligned transfers. Stores capture
their source before a base update. Packet timing involving AMR writes is not generally
modeled. The exact compiler refuses unsupported control-register effects and buffered
missed-stall conditions. `C6000 Linear Addressing` assumes `AMR` is 0, linear addressing,
where a function starts, and calls keep it, as TI's calling convention requires (SPRUI04
8.4). It skips functions that access `AMR` with `MVC` and entries that already have a value.
Assembly helpers that rely on a caller's circular mode without naming `AMR` therefore look
linear: set `AMR` at their entry with **Set Register Values**, or turn the analyzer off.

**The time-stamp counter is not modeled.** `TSCL` writes and `TSCL`/`TSCH` reads lift
to `c6000_tsc_start`, `c6000_tscl_read` and `c6000_tsch_read`; the stock emulator needs a
userop handler to run them.

**Linked-word operations require an external memory monitor.** LL and SL expose the
CPU-visible transfer and named link events. CMTL receives success from a userop; the
stock instruction emulator cannot infer another core's link state.

## TI COFF object files

Relocations follow SPRAAO8. `R_C60DIR15`, `R_C60SECT`, division, modulus, field loads and
the PC and segment pushes of relocation expressions are reported as unsupported. Types
5000h-5002h and 0076h are not in SPRAAO8; the files seen use them for debug records and
section alignment, so they are skipped. Relocations kept in a linked file are not applied.

The data page is the start of `.bss`, as in TI's linker. An undefined near symbol is placed
after the sections, so its `B14` offset can be too large to encode; that relocation is
reported and left alone. A function that ends in the last packet of a section can leave an
error bookmark there, because the packet's compact header appears to fall through.

## Floating point and arithmetic

Selected instructions model rounding modes, special values and status events, but
status-register coverage is not complete across the ISA. ADDSP/SUBSP and ADDDP/SUBDP use
FADCR; MPYSP, MPYSPDP and MPYDP use FMCR. Supported DP arithmetic uses a quad-precision
intermediate to retain DP rounding. See the
[fixture catalog](regressions.md#integer-and-floating-point-execution) for
instruction-specific execution checks.

Reciprocal estimates implement documented special cases and FAUCR flags with an
eight-bit-accurate seed. TI does not publish the seed lookup table, so ordinary results
are not proven bit-exact against hardware.

The `analysis` language variants simplify single-precision arithmetic and use an opaque
status userop. They are reading aids; use the default languages for emulation and exact
rounding/status checks.

The published RPACK2 execution rule and compiler guide specify a saturating left shift.
For the manual's `0xFEDCBA98` example this yields upper halfword `0xFDB9`, while the
worked example prints `0xFDBA`. The implementation follows the stated operation.

## Loops, interrupts and exceptions

Software-loop instructions lift to named userops and receive analyzer bookmarks. The
loop replay helper models buffer control separately from instruction execution. The
exact compiler supports normal counted/while loops, but nested reload and loop
interrupt/restart remain unsupported there. Detailed callback, reload and handoff
contracts are in the [loop-conformance guide](software-loop-conformance.md).

DINT/RINT update modeled TSR/CSR interrupt-enable fields. B IRP restores GIE and B NRP
sets NMIE; the remaining ITSR/NTSR-to-TSR restore is not modeled. IDLE emits a scheduler
event; the stock emulator does not suspend until an interrupt on its own.

SWE/SWENR transitions are instruction-level models. `NRP = inst_next` is exact when SWE
ends its execute packet. Parallel companions and simultaneous exception priority require
a packet-aware executor.

## Function ID

Only the [database generator](internals.md#function-id) is shipped. A database derived
from TI's run-time library is not distributed because its licensing must be assessed
separately.
