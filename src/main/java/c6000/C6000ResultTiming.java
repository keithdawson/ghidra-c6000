// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import c6000.C6000PacketInputs.Effects;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Delays a load's or multiply's result until the instructions that still need the old
 * register value have run.
 *
 * <p>A load writes its register in E5 and a multiply in E2 or E4 (SPRUFE8B 4.2), and code
 * may use the register until then. Default p-code writes the result at once. Where a later
 * instruction reads the old value, or writes the register before the result replaces it, the
 * {@code c_out_*} context makes the producer hold its result in a hidden register and a
 * later instruction land it. That instruction need not be the one of the landing cycle: it
 * is the last one that needs the old value, so nothing between the two can tell.
 *
 * <p>Both instructions must lie on one straight path that no other flow enters. A result
 * still pending at a branch's target, at a join or at the end of a software loop's body
 * keeps landing at once.
 */
final class C6000ResultTiming {

    private static final int MAX_PATH = 96;
    /** Cycles past the longest latency in which a landing instruction may still be found. */
    private static final int SLACK = 6;

    /**
     * Two-operand shifts whose latency the generic .M rule only assumes. An early landing
     * is the plain model; a late one could be a new error.
     */
    private static final Set<String> UNCONFIRMED = Set.of("SSHVL", "SSHVR");

    private static final List<String> HOLD = List.of("c_in_save_reg", "c_out_hold_pair", "c_out_hold_if");
    private static final List<String> LAND = List.of("c_in_read_reg", "c_out_land_pair", "c_out_land_if");

    private record Slot(Address at, Effects effects, int cycle) { }

    /** The producer's register, or the pair from it, lands after the {@code landing} instruction. */
    record Delay(Address producer, int register, boolean pair, boolean guarded, Address landing) {
        List<Integer> values() {
            return List.of(register, pair ? 1 : 0, guarded ? 1 : 0);
        }
    }

    private final Program program;
    private final Listing listing;
    private final C6000PacketInputs inputs;
    /** Loop-buffer commands and SPMASKed setup: they do not run with the body around them. */
    private Set<Address> still = Set.of();

    private C6000ResultTiming(Program program) {
        this.program = program;
        listing = program.getListing();
        inputs = new C6000PacketInputs(program);
    }

    /** Delay the results that instructions in the set see too early; returns how many. */
    static int apply(Program program, AddressSetView set, TaskMonitor monitor) throws Exception {
        var timing = new C6000ResultTiming(program);
        List<Delay> delays = timing.plan(set, monitor);
        while (true) {
            Address failed = timing.write(delays, set, monitor);
            if (failed == null) return delays.size();
            // One end of a pair could not be re-decoded: drop the pair and settle the rest.
            Instruction owner = carrier(program, program.getListing().getInstructionContaining(failed));
            int before = delays.size();
            delays.removeIf(delay -> owner == null || owner.equals(timing.carrierAt(delay.producer())) ||
                owner.equals(timing.carrierAt(delay.landing())));
            if (delays.size() == before) return delays.size();
        }
    }

    private List<Delay> plan(AddressSetView set, TaskMonitor monitor) throws Exception {
        var delays = new ArrayList<Delay>();
        still = new HashSet<>();
        boolean loop = false;
        for (Instruction producer : listing.getInstructions(set, true)) {
            monitor.checkCancelled();
            String name = C6000CallAnalyzer.baseName(producer);
            if (name.startsWith("SPLOOP")) loop = !loop(producer);
            else if (name.startsWith("SPKERNEL")) loop = false;
            if (loop || still.contains(producer.getAddress()) || C6000CallAnalyzer.resultDelay(producer) == 0 || producer.getFlowType().isCall() ||
                UNCONFIRMED.contains(name.split("\\.")[0])) continue;
            Delay delay = plan(producer, delays);
            if (delay != null) delays.add(delay);
        }
        return delays;
    }

    /** Note what a software loop does not repeat; false if its parts cannot be told apart. */
    private boolean loop(Instruction start) throws MemoryAccessException {
        Instruction kernel = C6000SoftwareLoops.findKernel(listing, start);
        if (kernel == null) return false;
        try {
            var source = C6000HardwareLoops.source(program, start, kernel);
            still.addAll(source.once());
            still.addAll(source.control());
            return true;
        }
        catch (C6000HardwareLoops.Refused e) {
            return false;
        }
    }

    /** Whether two delays that overlap in time would share a hidden register. */
    private static boolean conflict(Delay a, Delay b) {
        // Each runs along ascending addresses.
        if (a.landing().compareTo(b.producer()) < 0 || b.landing().compareTo(a.producer()) < 0) return false;
        // One instruction can land one result only.
        if (a.landing().equals(b.landing())) return true;
        if (a.guarded() && b.guarded()) return true;
        return a.register() <= b.register() + (b.pair() ? 1 : 0) && b.register() <= a.register() + (a.pair() ? 1 : 0);
    }

    private Delay plan(Instruction producer, List<Delay> others) throws Exception {
        List<Slot> path;
        try {
            path = path(producer);
        }
        catch (MemoryAccessException e) {
            return null;
        }
        Effects load = path.get(0).effects();
        if (load == null || load.delayed().isEmpty() || load.flow()) return null;
        BitSet result = load.delayed();
        int first = result.nextSetBit(0), words = result.cardinality();
        if (words > 2 || words == 2 && ((first & 1) != 0 || !result.get(first + 1))) return null;

        boolean early = false, guarded = false, defaulted = false;
        // The last path index that needs the old register, and the first that needs it landed.
        int old = 0, landed = path.size(), alternative = path.size();
        var written = new BitSet();
        for (int i = 1; i < path.size(); i++) {
            Slot slot = path.get(i);
            Effects next = slot.effects();
            int cycle = slot.cycle();
            // Never both run: the predicates are opposite and their register is unchanged.
            boolean exclusive = load.guard() >= 0 && load.guard() == next.guard() &&
                load.inverted() != next.inverted() && !result.get(load.guard()) && !written.get(load.guard());
            boolean reads = next.guard() >= 0 && result.get(next.guard()) || next.reads().intersects(result);
            boolean writes = next.writes().intersects(result);
            written.or(next.writes());
            if (reads && !exclusive) {
                // Some double-precision operands and results take two cycles.
                if (next.lateReads() && cycle <= load.delay() && cycle + 3 > load.delay() ||
                    load.split() && cycle == load.delay()) return null;
                if (cycle <= load.delay()) {
                    // Readers in the producer's own packet are C6000PacketInputs' concern.
                    early |= cycle > 0;
                    old = i;
                }
                else landed = Math.min(landed, i);
            }
            if (!writes) continue;
            boolean late = next.delayed().intersects(result);
            int lands = cycle + (late ? next.delay() : 0);
            if (exclusive) {
                // Runs only when the producer did not; an unconditional landing would undo it.
                if (cycle <= load.delay()) alternative = Math.min(alternative, i);
                else landed = Math.min(landed, i);
            }
            else if (lands >= load.delay() && (late || cycle > load.delay())) {
                if (lands == load.delay()) return null;
                landed = Math.min(landed, i);
            }
            else if (late || cycle == load.delay()) return null;
            else if (cycle == 0 && context(slot.at(), "c_in_late") != 0) {
                // C6000PacketInputs already keeps the load's result over this default.
                defaulted = true;
            }
            else {
                early = true;
                guarded |= load.guard() >= 0;
                old = i;
            }
        }
        if (!early || defaulted || old >= landed) return null;
        guarded |= alternative <= old;
        var delay = List.of(first, words - 1, guarded ? 1 : 0);
        if (!holds(producer.getAddress(), delay)) return null;
        for (int i = Math.max(old, 1); i < landed; i++) {
            // Do not land after an exclusive write that the producer's absence allowed.
            if (!guarded && i >= alternative) return null;
            Slot slot = path.get(i);
            if (slot.effects().flow() || !lands(slot.at())) continue;
            var planned = new Delay(producer.getAddress(), first, words == 2, guarded, slot.at());
            if (others.stream().noneMatch(other -> conflict(other, planned))) return planned;
        }
        return null;
    }

    /** The producer and what must follow it, up to a transfer, a join or a loop. */
    private List<Slot> path(Instruction producer) throws Exception {
        var path = new ArrayList<Slot>();
        Instruction branch = carrier(program, producer);
        Address end = branch == null || branch.equals(producer) ? null : windowEnd(branch);
        int limit = C6000CallAnalyzer.resultDelay(producer) + SLACK;
        int cycle = 0, span = 1 + C6000CallAnalyzer.extraCycles(program, producer);
        for (Address before : C6000ExecutionPackets.issuePrefix(program, producer.getAddress())) {
            Instruction peer = listing.getInstructionAt(before);
            if (peer != null) span = Math.max(span, 1 + C6000CallAnalyzer.extraCycles(program, peer));
        }
        path.add(new Slot(producer.getAddress(), inputs.effects(producer.getAddress()), 0));
        Instruction current = producer;
        boolean kernel = false;
        while (path.size() < MAX_PATH && (end == null || current.getMaxAddress().compareTo(end) < 0)) {
            if (!C6000ExecutionPackets.parallelWithNext(program, current)) {
                if (kernel) break;
                cycle += span;
                span = 1;
                if (cycle > limit) break;
            }
            Address at = current.getMaxAddress().next();
            if (at != null && program.getMemory().contains(at) && C6000ExecutionPackets.isHeader(program, at)) {
                at = at.add(4);
            }
            if (at == null || (current = listing.getInstructionAt(at)) == null || barrier(current) || entered(at)) break;
            Effects effects = inputs.effects(at);
            if (effects == null) break;
            path.add(new Slot(at, effects, cycle));
            // The rest of the SPKERNEL packet still belongs to the loop body.
            kernel |= C6000CallAnalyzer.baseName(current).startsWith("SPKERNEL");
            span = Math.max(span, 1 + C6000CallAnalyzer.extraCycles(program, current));
            if (effects.flow()) {
                // Without native slots the transfer leaves at once.
                Address window = windowEnd(current);
                if (window == null) break;
                if (end == null || window.compareTo(end) < 0) end = window;
            }
        }
        return path;
    }

    /** Loop buffers replay instructions, and IDLE waits for any number of cycles. */
    private static boolean barrier(Instruction instruction) {
        String name = C6000CallAnalyzer.baseName(instruction);
        return name.startsWith("SPLOOP") || name.equals("IDLE");
    }

    /** Whether flow other than the preceding instruction's reaches the address. */
    private boolean entered(Address at) {
        if (program.getFunctionManager().getFunctionAt(at) != null) return true;
        for (var it = program.getReferenceManager().getReferencesTo(at); it.hasNext();) {
            var type = it.next().getReferenceType();
            if (type.isFlow() && !type.isFallthrough()) return true;
        }
        return false;
    }

    /** The branch whose native delay window holds the instruction, else the instruction itself. */
    private static Instruction carrier(Program program, Instruction instruction) {
        while (instruction != null && instruction.isInDelaySlot()) {
            instruction = program.getListing().getInstructionBefore(instruction.getAddress());
        }
        return instruction;
    }

    private Instruction carrierAt(Address at) {
        return carrier(program, listing.getInstructionAt(at));
    }

    /** Last byte of the branch's native delay window, or null if it has none. */
    private static Address windowEnd(Instruction branch) {
        int bytes = branch.getPrototype().getDelaySlotByteCount();
        return bytes == 0 ? null : branch.getMaxAddress().add(bytes);
    }

    private int context(Address at, String field) {
        BigInteger value = program.getProgramContext().getValue(program.getRegister(field), at, false);
        return value == null ? 0 : value.intValue();
    }

    /** Whether the producer's packet marks leave room to name the held register. */
    private boolean holds(Address at, List<Integer> delay) {
        if (context(at, "c_in_late") != 0) return false;
        int save = context(at, "c_in_save");
        return save == 0 || save == delay.get(1) + 1 && context(at, "c_in_save_reg") == delay.get(0);
    }

    private boolean lands(Address at) {
        return !still.contains(at) && context(at, "c_in_late") == 0 && context(at, "c_in_read") == 0 &&
            context(at, "c_in_save") != C6000HardwareLoops.MARKED;
    }

    /** Make the set's marks exactly those of the delays; returns an address that could not be re-decoded. */
    private Address write(List<Delay> delays, AddressSetView set, TaskMonitor monitor) throws Exception {
        Map<Address, Map<Register, Integer>> wanted = new TreeMap<>();
        for (Instruction instruction : listing.getInstructions(set, true)) {
            if (context(instruction.getAddress(), "c_out_hold") != 0) {
                put(wanted, instruction.getAddress(), "c_out_hold", 0, HOLD, List.of(0, 0, 0));
            }
            if (context(instruction.getAddress(), "c_out_land") != 0) {
                put(wanted, instruction.getAddress(), "c_out_land", 0, LAND, List.of(0, 0, 0));
            }
        }
        for (Delay delay : delays) {
            put(wanted, delay.producer(), "c_out_hold", 1, HOLD, delay.values());
            put(wanted, delay.landing(), "c_out_land", 1, LAND, delay.values());
        }
        Register save = program.getRegister("c_in_save_reg");
        var regions = new TreeMap<Address, Map<Address, Map<Register, Integer>>>();
        for (var entry : wanted.entrySet()) {
            Address at = entry.getKey();
            // The packet's own save names the same register.
            if (context(at, "c_in_save") != 0) entry.getValue().remove(save);
            entry.getValue().entrySet().removeIf(mark -> context(at, mark.getKey().getName()) == mark.getValue());
            if (entry.getValue().isEmpty()) continue;
            Instruction owner = carrierAt(at);
            if (owner == null) return at;
            regions.computeIfAbsent(owner.getAddress(), key -> new HashMap<>()).put(at, entry.getValue());
        }
        for (var region : regions.entrySet()) {
            monitor.checkCancelled();
            try {
                C6000DelaySlots.redecode(program, region.getKey(), region.getValue());
            }
            catch (CancelledException e) {
                throw e;
            }
            catch (Exception e) {
                Msg.warn(this, "C6000 result timing left " + region.getKey() + " as it was: " + e.getMessage());
                return region.getKey();
            }
        }
        return null;
    }

    private void put(Map<Address, Map<Register, Integer>> wanted, Address at, String mode, int value,
            List<String> names, List<Integer> values) {
        var marks = wanted.computeIfAbsent(at, key -> new HashMap<>());
        marks.put(program.getRegister(mode), value);
        for (int i = 0; i < names.size(); i++) marks.put(program.getRegister(names.get(i)), values.get(i));
    }
}
