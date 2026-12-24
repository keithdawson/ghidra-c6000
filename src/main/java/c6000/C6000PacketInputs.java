// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

/**
 * Marks general registers that an execute packet overwrites before a later instruction
 * of the same packet reads them.
 *
 * <p>Parallel instructions read their inputs in E1, before any of them writes (SPRUFE8B
 * 3.5, 4.2), but SLEIGH lifts them one at a time. The {@code c_in_*} context makes the
 * writer keep the prior value and the reader use it. It must be set before the packet is
 * disassembled, so {@link C6000PacketContext#prime} calls this once the compact headers
 * are primed.
 *
 * <p>Left as they were: control registers, memory, a branch target written in its own
 * packet, the upper words that double-precision operations read after E1, an instruction
 * that needs two unrelated prior registers, a single-cycle result that an unpredicated load
 * replaces only cycles later, and packets that are already disassembled.
 */
final class C6000PacketInputs {

    /** Packet inputs in the context register; all zero decodes the plain instruction. */
    private static final List<String> FIELDS =
        List.of("c_in_save", "c_in_read", "c_in_guard", "c_in_save_reg", "c_in_read_reg",
            "c_in_late", "c_in_late_creg", "c_in_late_z", "c_out_hold", "c_out_land");

    static final int WORD = 1, PAIR = 2, FINAL = 3;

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

    /** Context for one instruction, in the order of FIELDS. */
    private static final class Marks {
        int save, read, guard, saveRegister, readRegister, late, lateCreg, lateZ;

        int[] values() {
            return new int[] { save, read, guard, saveRegister, readRegister, late, lateCreg, lateZ, 0, 0 };
        }
    }

    private final Program program;
    private final Register[] fields;
    private final Register hold, land;
    private final long[] banks = new long[2];
    private final Map<List<Object>, Effects> decoded = new HashMap<>();

    C6000PacketInputs(Program program) {
        this.program = program;
        fields = FIELDS.stream().map(program::getRegister).toArray(Register[]::new);
        hold = program.getRegister("c_out_hold");
        land = program.getRegister("c_out_land");
        for (int bank = 0; bank < 2; bank++) {
            banks[bank] = Math.min(offset(bank == 0 ? "A0" : "B0"), offset(bank == 0 ? "A1" : "B1"));
        }
    }

    private long offset(String name) {
        return program.getRegister(name).getAddress().getOffset();
    }

    /** Decode the plain instruction: an isolated decoder models packet inputs itself. */
    static void clear(Program program, ProcessorContextImpl context) {
        for (String name : FIELDS) {
            context.setRegisterValue(new RegisterValue(program.getRegister(name), BigInteger.ZERO));
        }
    }

    /**
     * Registers the instruction itself writes. Its p-code also puts back the register
     * whose prior value it borrowed, and can land another instruction's result.
     */
    static List<Object> results(Instruction instruction) {
        var results = new ArrayList<Object>(List.of(instruction.getResultObjects()));
        // A native delay carrier also lists its followers' results.
        if (instruction.getDelaySlotDepth() != 0 || C6000HardwareLoops.marked(instruction)) return results;
        Program program = instruction.getProgram();
        boolean lands = field(instruction, "c_out_land") != 0;
        int mode = lands ? field(instruction, "c_out_land_pair") + WORD : field(instruction, "c_in_read");
        if (mode != WORD && mode != PAIR) return results;
        int number = field(instruction, "c_in_read_reg");
        // The instruction may also write the register itself, before the other result lands.
        if (lands && writesItself(instruction, (number < 32 ? "A" : "B") + (number & 31), mode)) return results;
        String bank = number < 32 ? "A" : "B";
        int first = number & 31;
        results.removeIf(result -> {
            for (int i = first; i < first + (mode == PAIR ? 2 : 1); i++) {
                if (result.equals(program.getRegister(bank + i))) return true;
            }
            return mode == PAIR &&
                result.equals(program.getRegister(bank + (first + 1) + "_" + bank + first));
        });
        return results;
    }

    /** Whether p-code other than the landing copy writes the register or the pair from it. */
    private static boolean writesItself(Instruction instruction, String low, int words) {
        Program program = instruction.getProgram();
        int next = Integer.parseInt(low.substring(1)) + words - 1;
        Register first = program.getRegister(low), last = program.getRegister(low.charAt(0) + "" + next);
        Register held = program.getRegister(low + "_NEXT"), heldLast = program.getRegister(last.getName() + "_NEXT");
        for (PcodeOp op : instruction.getPcode()) {
            Varnode output = op.getOutput();
            if (output == null || !overlaps(output, first) && !overlaps(output, last)) continue;
            Varnode input = op.getInput(0);
            if (op.getOpcode() != PcodeOp.COPY || !overlaps(input, held) && !overlaps(input, heldLast)) return true;
        }
        return false;
    }

    private static boolean overlaps(Varnode node, Register register) {
        return node.intersects(new Varnode(register.getAddress(), register.getMinimumByteSize()));
    }

    /** A context field of the instruction; unset bits are zero. */
    static int field(Instruction instruction, String name) {
        BigInteger value = instruction.getValue(instruction.getProgram().getRegister(name), false);
        return value == null ? 0 : value.intValue();
    }

    /** Mark every execute packet that starts in or extends into the primed fetch packets. */
    static void prime(Program program, AddressSet fetchPackets, TaskMonitor monitor)
            throws Exception {
        var inputs = new C6000PacketInputs(program);
        for (var range : fetchPackets.getAddressRanges()) {
            Address at = inputs.packetStart(range.getMinAddress());
            while (at != null && at.compareTo(range.getMaxAddress()) <= 0) {
                if (monitor != null) monitor.checkCancelled();
                at = inputs.packet(at, range.getMaxAddress());
            }
        }
    }

    private Address packetStart(Address first) {
        try {
            var prefix = C6000ExecutionPackets.issuePrefix(program, first);
            Address start = first;
            for (Address at : prefix) if (at.compareTo(start) < 0) start = at;
            return start;
        }
        catch (MemoryAccessException | IllegalArgumentException e) {
            return first;
        }
    }

    /** Mark one execute packet and return the address after it, or null at the end of the range. */
    private Address packet(Address start, Address last) throws Exception {
        var packet = new ArrayList<Address>();
        Address at = start;
        try {
            while (true) {
                if (C6000ExecutionPackets.isHeader(program, at)) {
                    at = at.addNoWrap(4);
                    continue;
                }
                int length = C6000ExecutionPackets.instructionLengthAt(program, at);
                boolean parallel = C6000ExecutionPackets.parallelAt(program, at);
                packet.add(at);
                at = at.addNoWrap(length);
                if (!parallel) break;
            }
        }
        catch (MemoryAccessException | ghidra.program.model.address.AddressOverflowException e) {
            // Data, a gap, or the end of memory. Resume at the next aligned word.
            Address stuck = packet.isEmpty() ? at : packet.get(packet.size() - 1);
            mark(packet, List.of());
            long next = (stuck.getOffset() & ~3L) + 4;
            return next > last.getOffset() ? null : stuck.getNewAddress(next);
        }
        // SPRUFE8B 3.5: at most eight instructions; a longer chain is not code.
        mark(packet, packet.size() < 2 || packet.size() > 8 ? List.of() : plan(packet));
        return at;
    }

    /** Write the packet's marks, or clear stale ones; never touch a disassembled packet. */
    private void mark(List<Address> packet, List<Marks> plan) throws Exception {
        var context = program.getProgramContext();
        boolean changed = false;
        for (int i = 0; i < packet.size(); i++) {
            int[] wanted = plan.isEmpty() ? new int[fields.length] : plan.get(i).values();
            for (int f = 0; f < fields.length; f++) {
                changed |= value(packet.get(i), fields[f]) != wanted[f];
            }
        }
        if (!changed) return;
        for (Address at : packet) {
            if (program.getListing().getInstructionContaining(at) != null) return;
            // C6000ResultTiming marked this packet together with another one.
            if (value(at, hold) != 0 || value(at, land) != 0) return;
        }
        for (int i = 0; i < packet.size(); i++) {
            int[] wanted = plan.isEmpty() ? new int[fields.length] : plan.get(i).values();
            Address at = packet.get(i);
            for (int f = 0; f < fields.length; f++) {
                if (value(at, fields[f]) != wanted[f]) {
                    context.setValue(fields[f], at, at, BigInteger.valueOf(wanted[f]));
                }
            }
        }
    }

    private int value(Address at, Register field) {
        BigInteger value = program.getProgramContext().getValue(field, at, false);
        return value == null ? 0 : value.intValue();
    }

    private List<Marks> plan(List<Address> packet) throws Exception {
        var effects = new ArrayList<Effects>();
        for (Address at : packet) effects.add(effects(at));
        var marks = new ArrayList<Marks>();
        var needed = new ArrayList<BitSet>();
        boolean any = false;
        for (int i = 0; i < effects.size(); i++) {
            var mark = new Marks();
            marks.add(mark);
            needed.add(new BitSet());
            Effects reader = effects.get(i);
            if (reader == null) continue;
            if (reader.guard >= 0 && writer(effects, i, reader.guard, false) >= 0) {
                mark.guard = 1;
                needed.get(i).set(reader.guard);
            }
            BitSet prior = new BitSet();
            for (int r = reader.reads.nextSetBit(0); r >= 0; r = reader.reads.nextSetBit(r + 1)) {
                if (writer(effects, i, r, true) >= 0) prior.set(r);
            }
            borrow(effects, i, prior, mark);
            if (mark.read != 0) needed.get(i).or(prior);
            any |= !needed.get(i).isEmpty() || mark.late != 0;
        }
        if (!any) return List.of();
        // Keep each value at or before its first writer. If that cannot be expressed,
        // drop the reader's marks and plan again: fewer marks always terminates.
        while (!keep(effects, marks, needed)) { }
        return marks;
    }

    /** Choose how the reader sees the prior registers; leaves read at 0 if it cannot. */
    private static void borrow(List<Effects> effects, int i, BitSet prior, Marks mark) {
        Effects reader = effects.get(i);
        if (reader.flow) return;
        int first = prior.nextSetBit(0);
        int landing = landing(effects, i);
        if (landing >= 0 && (prior.isEmpty() || prior.cardinality() == 1 && first == landing)) {
            Effects load = effects.get(lastWriter(effects, i, landing));
            mark.late = 1;
            mark.lateCreg = CREG.indexOf(load.guard) + 1;
            mark.lateZ = load.inverted ? 1 : 0;
            mark.readRegister = landing;
            mark.read = prior.isEmpty() ? 0 : FINAL;
            return;
        }
        BitSet own = (BitSet) prior.clone();
        own.and(reader.writes);
        if (prior.cardinality() == 1) {
            // A predicated reader that overwrites its own input would have to know
            // whether it ran before putting back what the packet wrote.
            if (!own.isEmpty() && reader.guard >= 0) return;
            mark.read = own.isEmpty() ? WORD : FINAL;
        }
        else if (prior.cardinality() == 2 && (first & 1) == 0 && prior.get(first + 1) && own.isEmpty()) {
            mark.read = PAIR;
        }
        else return;
        mark.readRegister = first;
    }

    /**
     * The one register this single-cycle instruction writes that an earlier predicated load
     * or multiply of the packet also writes, or -1. The predicate must still hold its E1 value.
     */
    private static int landing(List<Effects> effects, int i) {
        Effects writer = effects.get(i);
        if (writer.late) return -1;
        int found = -1;
        for (int r = writer.writes.nextSetBit(0); r >= 0; r = writer.writes.nextSetBit(r + 1)) {
            int w = lastWriter(effects, i, r);
            if (w < 0) continue;
            Effects load = effects.get(w);
            if (!load.late || !CREG.contains(load.guard) || load.reads.get(r) && load.updates) continue;
            if (load.guard == writer.guard && load.inverted != writer.inverted) continue;
            if (found >= 0 || lastWriter(effects, i, load.guard) >= 0) return -1;
            found = r;
        }
        return found;
    }

    private static int lastWriter(List<Effects> effects, int before, int register) {
        for (int w = before - 1; w >= 0; w--) {
            if (effects.get(w) != null && effects.get(w).writes.get(register)) return w;
        }
        return -1;
    }

    private static boolean keep(List<Effects> effects, List<Marks> marks, List<BitSet> needed) {
        var saves = new BitSet[effects.size()];
        for (var mark : marks) {
            mark.save = 0;
            mark.saveRegister = 0;
        }
        for (int i = 0; i < saves.length; i++) {
            for (int r = needed.get(i).nextSetBit(0); r >= 0; r = needed.get(i).nextSetBit(r + 1)) {
                int slot = first(effects, r);
                boolean placed = false;
                for (int s = slot; s >= 0 && !placed; s--) {
                    if (saves[s] != null && saves[s].get(r)) placed = true;
                }
                for (int s = slot; s >= 0 && !placed; s--) {
                    if (saves[s] == null) saves[s] = new BitSet();
                    if (saves[s].isEmpty() ||
                            saves[s].cardinality() == 1 && saves[s].get(r ^ 1)) {
                        saves[s].set(r);
                        placed = true;
                    }
                }
                if (!placed) {
                    needed.get(i).clear();
                    var dropped = marks.get(i);
                    dropped.read = dropped.readRegister = dropped.guard = dropped.late = dropped.lateCreg = dropped.lateZ = 0;
                    return false;
                }
            }
        }
        for (int s = 0; s < saves.length; s++) {
            if (saves[s] == null || saves[s].isEmpty()) continue;
            marks.get(s).save = saves[s].cardinality() == 1 ? WORD : PAIR;
            marks.get(s).saveRegister = saves[s].nextSetBit(0);
        }
        return true;
    }

    /** First instruction of the packet that writes the register. */
    private static int first(List<Effects> effects, int register) {
        for (int w = 0; w < effects.size(); w++) {
            if (effects.get(w) != null && effects.get(w).writes.get(register)) return w;
        }
        throw new IllegalStateException("no writer");
    }

    /**
     * An instruction before {@code reader} that writes the register, or -1. A writer on the
     * opposite predicate never runs together with the reader, so the reader's other inputs
     * are already its prior values (SPRUFE8B 3.7).
     */
    private static int writer(List<Effects> effects, int reader, int register, boolean exclusive) {
        Effects r = effects.get(reader);
        for (int i = 0; i < reader; i++) {
            Effects w = effects.get(i);
            if (w == null || !w.writes.get(register)) continue;
            if (exclusive && w.guard >= 0 && w.guard == r.guard && w.inverted != r.inverted) continue;
            return i;
        }
        return -1;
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
