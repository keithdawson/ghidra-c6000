// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.math.BigInteger;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** What each instruction of a loop buffer reads and writes on the hardware, by general register and cycle. */
final class C6000LoopEffects {

    /** SPRUFE8B 4.2.8, 4.2.12-4.2.16: the odd source words are read after E1. */
    private static final Set<String> LATE_ODD_READS = Set.of("ADDDP", "SUBDP", "CMPEQDP",
        "CMPGTDP", "CMPLTDP", "MPYDP", "MPYSPDP");

    /** SPRUFE8B 4.2.6-4.2.16: the low result word lands one cycle before the high one. */
    private static final Set<String> SPLIT_RESULTS = Set.of("ADDDP", "SUBDP", "MPYDP", "MPYSPDP",
        "MPYSP2DP", "MPYID", "INTDP", "INTDPU", "SPDP", "ABSDP", "RCPDP", "RSQRDP");

    /** Predicate registers in creg order from 1, SPRUFE8B Table 3-9, as register words. */
    private static final List<Integer> CREG = List.of(32, 33, 34, 1, 2, 0);

    /** Predicate encoding of a register word, or 0 if it cannot be one. */
    static int creg(int word) {
        return CREG.indexOf(word) + 1;
    }

    private static final int MAX_CACHED = 1 << 16;

    /** Register words are numbered A0-A31, B0-B31. */
    record Effects(BitSet reads, BitSet writes, int guard, boolean inverted,
            boolean flow, boolean late, boolean updates, BitSet delayed, int delay,
            boolean lateReads, boolean split) { }

    private final Program program;
    private final long[] banks = new long[2];
    private final Map<List<Object>, Effects> decoded = new HashMap<>();

    C6000LoopEffects(Program program) {
        this.program = program;
        for (int bank = 0; bank < 2; bank++) {
            banks[bank] = Math.min(offset(bank == 0 ? "A0" : "B0"), offset(bank == 0 ? "A1" : "B1"));
        }
    }

    private long offset(String name) {
        return program.getRegister(name).getAddress().getOffset();
    }

    /** What the plain instruction at this address reads and writes, or null if it does not decode. */
    Effects effects(Address at) throws Exception {
        var physical = C6000PacketContext.physicalDecodeFields(program, at);
        int length = C6000ExecutionPackets.instructionLengthAt(program, at);
        int code = length == 2 ? C6000PacketContext.halfword(program, at) : program.getMemory().getInt(at);
        List<Object> key = List.of(code, physical);
        if (decoded.containsKey(key)) return decoded.get(key);
        Instruction plain = plain(at);
        Effects effects = plain == null ? null : effects(plain);
        if (decoded.size() >= MAX_CACHED) decoded.clear();
        decoded.put(key, effects);
        return effects;
    }

    /** The instruction at the address without any mark, or null if it does not decode. */
    Instruction plain(Address at) throws Exception {
        var context = new ProcessorContextImpl(program.getLanguage());
        var physical = C6000PacketContext.physicalDecodeFields(program, at);
        int length = C6000ExecutionPackets.instructionLengthAt(program, at);
        for (var field : physical.entrySet()) {
            context.setRegisterValue(new RegisterValue(program.getRegister(field.getKey()),
                BigInteger.valueOf(field.getValue())));
        }
        // The compact followers and delay slots of a branch have their own effects.
        context.setRegisterValue(new RegisterValue(program.getRegister("c_flow_delay"), BigInteger.ZERO));
        context.setRegisterValue(new RegisterValue(program.getRegister("c_branch_terminal"), BigInteger.ONE));
        try {
            var memory = new DumbMemBufferImpl(program.getMemory(), at);
            var prototype = program.getLanguage().parse(memory, context, false);
            if (prototype.getLength() == length) {
                return new PseudoInstruction(program, at, prototype, memory, context);
            }
        }
        catch (UnknownInstructionException e) {
            // Undecodable: it has no lifted effects either.
        }
        return null;
    }

    private Effects effects(Instruction instruction) {
        String mnemonic = instruction.getMnemonicString();
        int close = mnemonic.indexOf(']');
        boolean inverted = mnemonic.startsWith("[!");
        int guard = -1;
        if (mnemonic.startsWith("[") && close > 0) {
            Register register = program.getRegister(mnemonic.substring(inverted ? 2 : 1, close));
            if (register != null) guard = word(register.getAddress().getOffset());
        }
        String name = C6000CallAnalyzer.baseName(instruction);
        String operation = name.split("\\.")[0];
        boolean guardSeen = guard < 0;
        var reads = new BitSet();
        var writes = new BitSet();
        for (PcodeOp op : instruction.getPcode()) {
            var inputs = op.getInputs();
            // The first comparison of the predicate register with zero is the predicate.
            boolean test = !guardSeen && (op.getOpcode() == PcodeOp.INT_EQUAL ||
                op.getOpcode() == PcodeOp.INT_NOTEQUAL) && inputs[0].isRegister() &&
                word(inputs[0].getOffset()) == guard && inputs[1].isConstant() &&
                inputs[1].getOffset() == 0;
            if (test) guardSeen = true;
            else for (Varnode input : inputs) words(input, reads, writes);
            words(op.getOutput(), writes, null);
        }
        if (LATE_ODD_READS.contains(operation)) {
            for (int r = 1; r < 64; r += 2) reads.clear(r);
        }
        var flow = instruction.getFlowType();
        // The link register of CALLP is written after its followers have run.
        if (flow.isCall()) writes.clear();
        // Results that land after E1. A load's last operand is its data; it also writes its base in E1.
        int delay = flow.isCall() ? 0 : C6000CallAnalyzer.resultDelay(instruction);
        var delayed = new BitSet();
        if (delay > 0 && operation.startsWith("LD")) {
            Register data = instruction.getRegister(instruction.getNumOperands() - 1);
            if (data != null) {
                words(new Varnode(data.getAddress(), data.getMinimumByteSize()), delayed, null);
            }
        }
        else if (delay > 0) delayed.or(writes);
        return new Effects(reads, writes, guard, inverted,
            flow.isJump() || flow.isCall() || flow.isTerminal(),
            operation.startsWith("LD") || name.contains(".M"),
            // The base register of an updating access is written in E1, not with the data.
            instruction.toString().contains("++") || instruction.toString().contains("--"),
            delayed, delay, LATE_ODD_READS.contains(operation), SPLIT_RESULTS.contains(operation));
    }

    private void words(Varnode node, BitSet into, BitSet except) {
        if (node == null || !node.isRegister()) return;
        for (long offset = node.getOffset(); offset < node.getOffset() + node.getSize(); offset++) {
            int word = word(offset);
            if (word >= 0 && (except == null || !except.get(word))) into.set(word);
        }
    }

    /** Number of a general register, A0-A31 then B0-B31. */
    int word(Register register) {
        return word(register.getOffset());
    }

    /** Register word at a register-space offset, or -1. Big-endian pairs store the odd word first. */
    private int word(long offset) {
        for (int bank = 0; bank < 2; bank++) {
            long slot = offset - banks[bank];
            if (slot < 0 || slot >= 128) continue;
            int word = (int) (slot >> 2);
            return bank * 32 + (program.getLanguage().isBigEndian() ? word ^ 1 : word);
        }
        return -1;
    }
}
