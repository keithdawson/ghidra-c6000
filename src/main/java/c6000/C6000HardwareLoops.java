// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import c6000.C6000LoopBuffer.Kind;
import c6000.C6000PacketInputs.Effects;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Decides whether a loop-buffer loop equals the ordinary loop over its body.
 *
 * <p>The buffer starts a new iteration every initiation interval, before the last one ends
 * (SPRUFE8B 7.4). The ordinary loop runs the SPMASKed setup once, then whole iterations one
 * after another. Both are executed symbolically for every iteration count that can differ
 * in shape: each register read must see the same writes in the same order, and so must the
 * code after the loop. Then the two compute the same registers. Memory accesses keep their
 * order within an iteration only: overlapping those of different iterations is legal just
 * where the program does not depend on their order.
 */
final class C6000HardwareLoops {

    /** Source instructions between SPLOOP and the end of SPKERNEL's packet. */
    record Source(Instruction start, Instruction kernel, List<Address> before, List<Address> once,
            List<Address> repeated, List<Address> control, Address startEnd, Address last) { }

    /**
     * An equivalent ordinary loop. {@code startEnd} and {@code last} end the SPLOOP and
     * SPKERNEL packets. A counted loop runs ILC plus {@code extra} times. A while loop
     * leaves after {@code exit}, or tests at the end of its body where that is null.
     */
    record Loop(Source source, Address body, Address after, Kind kind, int extra,
            Register predicate, boolean inverted, Address exit) { }

    /** Thrown with the reason a loop keeps its plain p-code. */
    static final class Refused extends Exception {
        Refused(String reason) { super(reason); }
    }

    /** One write of a register: the instruction and iteration, and whether it always happens. */
    private record Write(Address at, int iteration, boolean certain) { }

    /** The register an instruction reads, and every write its value can come from, latest first. */
    private record Read(Address at, int iteration, int register) { }

    private record Event(Address at, int iteration, int time) { }

    /** Value of c_in_save that gives the other packet-input fields their c_loop_* meaning. */
    static final int MARKED = 3;
    private static final int IDLE = 0, TOP = 1, TOP_SKIP = 2, TOP_ADD = 3, COUNT = 4, WHILE = 5, EXIT = 6, REPEAT = 7;
    private static final int MAX_DISTANCE = (1 << 12) - 1;
    private static final int MAX_STEPS = 64, MAX_WORLDS = 64;

    private static final int GUARD = 64;      // reads of the predicate, told apart from operands
    private static final int SAMPLE = 128;    // the loop's own predicate
    private static final int AFTER = -1;      // iteration number of code outside the loop
    private static final int MAX_AFTER = 64;

    private final Program program;
    private final Listing listing;
    private final C6000PacketInputs inputs;
    private final Map<Address, Effects> effects = new HashMap<>();

    C6000HardwareLoops(Program program) {
        this.program = program;
        listing = program.getListing();
        inputs = new C6000PacketInputs(program);
    }

    /** The equivalent ordinary loop of the SPLOOP instruction. */
    Loop prove(Instruction start) throws Exception {
        String name = C6000CallAnalyzer.baseName(start);
        boolean predicated = start.getMnemonicString().startsWith("[");
        Instruction kernel = C6000SoftwareLoops.findKernel(listing, start);
        if (kernel == null) throw new Refused("no SPKERNEL");
        if (C6000CallAnalyzer.baseName(kernel).equals("SPKERNELR")) throw new Refused("nested reload");
        C6000LoopBuffer buffer;
        try { buffer = C6000LoopBuffer.fromProgram(program, start, kernel); }
        catch (IllegalArgumentException e) { throw new Refused(e.getMessage()); }
        Kind kind = buffer.kind();
        if (kind != Kind.SPLOOPW && predicated) throw new Refused("nested reload");
        int ii = buffer.initiationInterval(), length = buffer.dynamicLength();
        if (kind == Kind.SPLOOPW && ii < 4) throw new Refused("while loop tests an earlier iteration");

        Source source = source(program, start, kernel);
        source = ordered(source);
        if (entered(source)) throw new Refused("flow enters the loop");
        for (var part : List.of(source.once(), source.repeated())) for (Address at : part) {
            Instruction i = listing.getInstructionAt(at);
            String op = C6000CallAnalyzer.baseName(i);
            if (effects(at).flow() || op.equals("IDLE")) throw new Refused("control flow in the body");
            if (op.startsWith("MVC") && i.toString().contains("ILC")) throw new Refused("body uses the loop counter");
        }
        Register predicate = null;
        boolean inverted = false;
        if (kind == Kind.SPLOOPW) {
            String text = start.getMnemonicString();
            inverted = text.startsWith("[!");
            predicate = program.getRegister(text.substring(inverted ? 2 : 1, text.indexOf(']')));
        }
        // SPLOOPD neither tests nor counts in its first three cycles (SPRUFE8B 7.9).
        int extra = kind == Kind.SPLOOPD ? 1 + 3 / ii : 0;
        Instruction after = next(program, listing.getInstructionAt(source.last()));
        if (after == null) throw new Refused("no code after the loop");
        int stages = (length + ii - 1) / ii;
        List<Address> first = List.of();             // the repeated part of the first stage
        Address exit = null;
        if (kind == Kind.SPLOOPW && stages > 1) {
            // The boundary that ends iteration n abandons iteration n + 1 after one stage,
            // so the ordinary loop leaves there. The first iteration cannot be abandoned.
            if (!holds(start.getAddress(), predicate, inverted)) throw new Refused("the first while test is not known to hold");
            first = new ArrayList<>();
            var early = new HashSet<Address>();
            buffer.replayWhile(0, 512, cycle -> {
                for (var op : cycle.operations) {
                    if (op.iteration == 0 && op.sourceCycle < ii) early.add(op.instruction.getMinAddress());
                }
            }, () -> false);
            for (Address at : source.repeated()) if (early.contains(at)) first.add(at);
            exit = exit(source, first);
        }
        var loop = new Loop(source, buffer.bodyStart(), after.getAddress(), kind, extra, predicate, inverted, exit);
        if (!carries(source.startEnd()) || !carries(source.last())) throw new Refused("no room for the loop's branch");
        int least = kind == Kind.SPLOOP ? 0 : Math.max(extra, 1);
        for (int count = least; count <= least + stages + 2; count++) check(loop, buffer, first, after, count);
        return loop;
    }

    /** Whether the instruction carries one of this class's marks. */
    static boolean marked(Instruction instruction) {
        return C6000PacketInputs.field(instruction, "c_in_save") == MARKED;
    }

    /** Show the loops in the set as ordinary loops where that is proved; returns how many now are. */
    static int apply(Program program, AddressSetView set, TaskMonitor monitor) throws Exception {
        var loops = new C6000HardwareLoops(program);
        var starts = new ArrayList<Instruction>();
        for (Instruction i : program.getListing().getInstructions(set, true)) {
            if (C6000CallAnalyzer.baseName(i).startsWith("SPLOOP") && !marked(i)) starts.add(i);
        }
        int shown = 0;
        for (Instruction start : starts) {
            monitor.checkCancelled();
            try {
                if (loops.write(loops.prove(start))) shown++;
            }
            catch (Refused | MemoryAccessException e) {
                Msg.debug(C6000HardwareLoops.class, "C6000 loop at " + start.getAddress() + " stays as it is: " + e.getMessage());
            }
        }
        return shown;
    }

    private boolean write(Loop loop) throws Exception {
        Source source = loop.source();
        var marks = new TreeMap<Address, Map<Register, Integer>>();
        for (Address at : source.once()) mark(marks, at, IDLE, false, 0, 0, 0);
        for (Address at : source.control()) mark(marks, at, IDLE, false, 0, 0, 0);
        Address start = source.start().getAddress(), top = source.startEnd(), end = source.last();
        if (!top.equals(start)) mark(marks, start, IDLE, false, 0, 0, 0);
        int act = loop.kind() == Kind.SPLOOP ? TOP_SKIP : loop.kind() == Kind.SPLOOPD ? TOP_ADD : TOP;
        mark(marks, top, act, !top.equals(start), act == TOP_SKIP ? loop.after().subtract(top) : 0, loop.extra(),
            source.once().isEmpty() ? 0 : 1);
        int creg = loop.predicate() == null ? 0 : C6000PacketInputs.creg(word(loop.predicate()));
        int z = loop.inverted() ? 1 : 0;
        boolean own = !source.control().contains(end) && !source.once().contains(end);
        long back = end.subtract(loop.body());
        if (loop.kind() != Kind.SPLOOPW) mark(marks, end, COUNT, own, back, 0, 0);
        else if (loop.exit() == null) mark(marks, end, WHILE, own, back, creg, z);
        else {
            mark(marks, end, REPEAT, own, back, 0, 0);
            Address exit = loop.exit();
            mark(marks, exit, EXIT, !source.control().contains(exit) && !source.once().contains(exit),
                loop.after().subtract(exit), creg, z);
        }
        var done = new ArrayList<Address>();
        try {
            for (var entry : marks.entrySet()) {
                C6000DelaySlots.redecode(program, entry.getKey(), Map.of(entry.getKey(), entry.getValue()));
                done.add(entry.getKey());
            }
            return true;
        }
        catch (Exception e) {
            Msg.warn(this, "C6000 loop at " + start + " stays as it is: " + e.getMessage());
            // Half a loop would be wrong; the packet inputs of its commands and setup were clear.
            for (Address at : done) {
                var clear = new HashMap<Register, Integer>();
                for (Register field : marks.get(at).keySet()) clear.put(field, 0);
                C6000DelaySlots.redecode(program, at, Map.of(at, clear));
            }
            return false;
        }
    }

    private void mark(Map<Address, Map<Register, Integer>> marks, Address at, int act, boolean keep, long distance,
            int extra, int setup) throws Refused {
        if (distance < 0 || (distance >> 1) > MAX_DISTANCE) throw new Refused("body too long for a mark");
        var fields = new HashMap<Register, Integer>();
        fields.put(program.getRegister("c_out_hold"), 0);
        fields.put(program.getRegister("c_out_land"), 0);
        fields.put(program.getRegister("c_in_save"), MARKED);
        fields.put(program.getRegister("c_loop_act"), act);
        fields.put(program.getRegister("c_loop_keep"), keep ? 1 : 0);
        fields.put(program.getRegister("c_loop_dist"), (int) (distance >> 1));
        fields.put(program.getRegister("c_loop_extra"), extra);
        fields.put(program.getRegister("c_loop_setup"), setup);
        marks.put(at, fields);
    }

    /** P-code of the SPMASKed setup of the loop whose SPLOOP packet ends at the address. */
    static List<Instruction> setup(Program program, Address top) throws Exception {
        var loops = new C6000HardwareLoops(program);
        Instruction start = program.getListing().getInstructionAt(top);
        while (start != null && !C6000CallAnalyzer.baseName(start).startsWith("SPLOOP")) {
            start = program.getListing().getInstructionBefore(start.getAddress());
        }
        Instruction kernel = start == null ? null : C6000SoftwareLoops.findKernel(program.getListing(), start);
        if (kernel == null) throw new Refused("no loop ends its first packet at " + top);
        Source source = loops.ordered(source(program, start, kernel));
        if (!source.startEnd().equals(top)) throw new Refused("no loop ends its first packet at " + top);
        var setup = new ArrayList<Instruction>();
        for (Address at : source.once()) {
            Instruction plain = loops.inputs.plain(at);
            if (plain == null) throw new Refused("undecoded instruction at " + at);
            setup.add(plain);
        }
        return setup;
    }

    /** Sort the instructions of a loop by what the buffer does with them. */
    static Source source(Program program, Instruction start, Instruction kernel) throws MemoryAccessException, Refused {
        List<Address> before = new ArrayList<>(), once = new ArrayList<>(), repeated = new ArrayList<>(), control = new ArrayList<>();
        Instruction i = start;
        while (C6000ExecutionPackets.parallelWithNext(program, i)) {
            i = next(program, i);
            if (i == null) throw new Refused("undecoded SPLOOP packet");
            before.add(i.getAddress());
        }
        Address startEnd = i.getAddress();
        int mask = 0;
        while (true) {
            i = next(program, i);
            if (i == null) throw new Refused("undecoded body");
            String op = C6000CallAnalyzer.baseName(i);
            if (op.equals("SPMASKR")) throw new Refused("nested reload");
            if (op.equals("SPMASK")) mask |= (int) i.getScalar(0).getUnsignedValue();
            if (op.equals("SPMASK") || op.equals("SPKERNEL")) control.add(i.getAddress());
            else if ((C6000LoopBuffer.unitBit(i.getMnemonicString()) & mask) != 0) once.add(i.getAddress());
            else repeated.add(i.getAddress());
            if (C6000ExecutionPackets.parallelWithNext(program, i)) continue;
            mask = 0;
            if (i.getAddress().compareTo(kernel.getAddress()) >= 0) break;
        }
        return new Source(start, kernel, before, once, repeated, control, startEnd, i.getAddress());
    }

    /** The setup with every reader before the writer of its register, as in the packet's one cycle. */
    private Source ordered(Source source) throws Exception {
        var setup = new ArrayList<Address>();
        var packet = new ArrayList<Address>();
        for (int i = 0; i < source.once().size(); i++) {
            Address at = source.once().get(i);
            packet.add(at);
            boolean more = i + 1 < source.once().size() && samePacket(at, source.once().get(i + 1));
            if (more) continue;
            while (!packet.isEmpty()) {
                Address next = null;
                for (Address candidate : packet) {
                    if (next == null && packet.stream().noneMatch(o -> !o.equals(candidate) && reads(o, candidate))) next = candidate;
                }
                if (next == null) throw new Refused("setup exchanges registers");
                setup.add(next);
                packet.remove(next);
            }
        }
        return new Source(source.start(), source.kernel(), source.before(), setup, source.repeated(),
            source.control(), source.startEnd(), source.last());
    }

    private boolean samePacket(Address a, Address b) throws MemoryAccessException {
        for (Address at = a; at.compareTo(b) < 0;) {
            Instruction i = listing.getInstructionAt(at);
            if (!C6000ExecutionPackets.parallelWithNext(program, i)) return false;
            at = next(program, i).getAddress();
        }
        return true;
    }

    /** Whether the first instruction reads what the second writes. */
    private boolean reads(Address reader, Address writer) {
        try {
            Effects r = effects(reader), w = effects(writer);
            return r.reads().intersects(w.writes()) || r.guard() >= 0 && w.writes().get(r.guard());
        }
        catch (Exception e) {
            return true;
        }
    }

    /** Whether another instruction's flow reaches the loop after its first instruction. */
    private boolean entered(Source source) {
        if (listing.getInstructionAt(source.start().getAddress()).isInDelaySlot()) return true;
        for (Instruction i = next(program, source.start()); i != null && i.getAddress().compareTo(source.last()) <= 0; i = next(program, i)) {
            if (flowsTo(i.getAddress()) || i.isInDelaySlot()) return true;
        }
        return false;
    }

    private boolean flowsTo(Address at) {
        if (program.getFunctionManager().getFunctionAt(at) != null) return true;
        for (var it = program.getReferenceManager().getReferencesTo(at); it.hasNext();) {
            var type = it.next().getReferenceType();
            if (type.isFlow() && !type.isFallthrough()) return true;
        }
        return false;
    }

    /** Which registers are known to be zero or not, before and after the current packet's writes. */
    private record World(long known, long nonzero, long nextKnown, long nextNonzero) {
        World assume(int register, boolean value, long written) {
            long bit = 1L << register;
            boolean both = (written & bit) == 0;
            return new World(known | bit, value ? nonzero | bit : nonzero & ~bit, both ? nextKnown | bit : nextKnown,
                both ? value ? nextNonzero | bit : nextNonzero & ~bit : nextNonzero);
        }
        World write(int register, boolean certain, boolean value) {
            long bit = 1L << register;
            return new World(known, nonzero, certain ? nextKnown | bit : nextKnown & ~bit,
                value ? nextNonzero | bit : nextNonzero & ~bit);
        }
        World next() { return new World(nextKnown, nextNonzero, nextKnown, nextNonzero); }
        Boolean value(int register) { return (known >> register & 1) == 0 ? null : (nonzero >> register & 1) != 0; }
    }

    /** An instruction on the way to the loop; {@code taken} if the path leaves by this branch. */
    private record Step(Instruction at, boolean taken) { }

    /** Whether every way to the loop leaves the while predicate at a value that continues. */
    private boolean holds(Address loop, Register predicate, boolean inverted) throws Exception {
        return holds(loop, List.of(), word(predicate), inverted, new int[] { MAX_STEPS });
    }

    /** The path from the address to the loop decides it, or each way to the address does. */
    private boolean holds(Address at, List<Step> path, int predicate, boolean inverted, int[] steps) throws Exception {
        if (continues(path, predicate, inverted)) return true;
        if (--steps[0] < 0 || program.getFunctionManager().getFunctionAt(at) != null) return false;
        for (var it = program.getReferenceManager().getReferencesTo(at); it.hasNext();) {
            var reference = it.next();
            var type = reference.getReferenceType();
            if (!type.isFlow() || type.isFallthrough()) continue;
            Instruction branch = listing.getInstructionAt(reference.getFromAddress());
            if (!type.isJump() || type.isComputed() || branch == null || marked(branch) || branch.isInDelaySlot()) return false;
            int bytes = branch.getPrototype().getDelaySlotByteCount();
            if (bytes == 0) return false;
            var longer = new ArrayList<Step>();
            longer.add(new Step(branch, true));
            Address end = branch.getMaxAddress().add(bytes);
            for (Instruction i = next(program, branch); i != null && i.getAddress().compareTo(end) <= 0; i = next(program, i)) {
                longer.add(new Step(i, false));
            }
            longer.addAll(path);
            if (!holds(branch.getAddress(), longer, predicate, inverted, steps)) return false;
        }
        Instruction before = listing.getInstructionBefore(at);
        if (before != null && C6000CallAnalyzer.baseName(before).equals("CPKT")) {
            return before.getMaxAddress().next().equals(at) &&
                holds(before.getAddress(), path, predicate, inverted, steps);
        }
        if (before == null || !before.getMaxAddress().next().equals(at) || marked(before)) return false;
        String op = C6000CallAnalyzer.baseName(before);
        Effects e = inputs.effects(before.getAddress());
        if (e == null || op.startsWith("SP") || op.equals("IDLE") || e.flow() && e.guard() < 0) return false;
        var longer = new ArrayList<Step>();
        longer.add(new Step(before, false));
        longer.addAll(path);
        return holds(before.getAddress(), longer, predicate, inverted, steps);
    }

    /** Whether the predicate continues after the path, whatever the registers held before it. */
    private boolean continues(List<Step> path, int predicate, boolean inverted) throws Exception {
        var worlds = List.of(new World(0, 0, 0, 0));
        var pending = new HashMap<Integer, Integer>();
        int cycle = 0, span = 1, leaves = 0;
        long written = 0;
        for (Step step : path) {
            Instruction i = step.at();
            Effects e = effects(i.getAddress());
            String op = C6000CallAnalyzer.baseName(i).split("\\.")[0];
            int source = e.reads().nextSetBit(0);
            boolean copies = op.equals("MV") && e.reads().cardinality() == 1 && e.writes().cardinality() == 1;
            boolean constant = op.equals("MVK") && i.getScalar(0) != null;
            for (int register : new int[] { e.guard(), copies ? source : -1 }) {
                if (register < 0) continue;
                if (pending.getOrDefault(register, -1) >= cycle) return false;
                var split = new ArrayList<World>();
                for (World w : worlds) {
                    if (w.value(register) != null) split.add(w);
                    else for (boolean value : new boolean[] { false, true }) split.add(w.assume(register, value, written));
                }
                worlds = split;
            }
            if (worlds.size() > MAX_WORLDS) return false;
            if (e.flow()) {
                // The path goes on, so an untaken branch did not run: its transfer would have come first.
                if (e.guard() >= 0) {
                    worlds = worlds.stream().filter(w -> (w.value(e.guard()) != e.inverted()) == step.taken()).toList();
                }
                if (!step.taken()) leaves = cycle + 6;
            }
            else for (int r = e.writes().nextSetBit(0); r >= 0; r = e.writes().nextSetBit(r + 1)) {
                if (pending.getOrDefault(r, -1) >= cycle) return false;
                int register = r;
                if (e.delayed().get(r)) pending.put(r, cycle + e.delay());
                worlds = worlds.stream().map(w -> {
                    if (e.guard() >= 0 && w.value(e.guard()) == e.inverted()) return w;
                    return w.write(register, constant || copies, constant ? i.getScalar(0).getValue() != 0 :
                        copies && w.value(source));
                }).toList();
                written |= 1L << r;
            }
            span = Math.max(span, 1 + C6000CallAnalyzer.extraCycles(program, i));
            if (C6000ExecutionPackets.parallelWithNext(program, i)) continue;
            cycle += span;
            span = 1;
            written = 0;
            worlds = worlds.stream().map(World::next).distinct().toList();
        }
        return cycle >= leaves && pending.getOrDefault(predicate, -1) < cycle && !worlds.isEmpty() &&
            worlds.stream().allMatch(w -> w.value(predicate) != null && w.value(predicate) != inverted);
    }

    /** An instruction between the stages, in address order, whose context can hold the exit. */
    private Address exit(Source source, List<Address> first) throws Refused {
        Address lastFirst = first.get(first.size() - 1), nextStage = null;
        for (Address at : source.repeated()) {
            if (nextStage == null && at.compareTo(lastFirst) > 0 && !idles(at)) nextStage = at;
        }
        // Idle and setup instructions have no effect here, so any place among them will do.
        Address earliest = lastFirst;
        for (int i = first.size() - 1; i > 0 && idles(first.get(i)); i--) earliest = first.get(i - 1);
        Address end = nextStage == null ? source.last() : nextStage;
        for (Instruction i = listing.getInstructionAt(earliest); i != null && i.getAddress().compareTo(end) < 0; i = next(program, i)) {
            if (carries(i.getAddress())) return i.getAddress();
        }
        throw new Refused("no room for the exit");
    }

    private boolean idles(Address at) {
        return C6000CallAnalyzer.baseName(listing.getInstructionAt(at)).equals("NOP");
    }

    /** Whether the instruction's context is free for a loop mark; the setup keeps no marks of its own. */
    private boolean carries(Address at) {
        Instruction i = listing.getInstructionAt(at);
        for (String field : List.of("c_in_save", "c_in_read", "c_in_guard", "c_in_late", "c_out_hold", "c_out_land")) {
            if (C6000PacketInputs.field(i, field) != 0) return false;
        }
        return true;
    }

    private static Instruction next(Program program, Instruction i) {
        Address at = i.getMaxAddress().next();
        Instruction next = at == null ? null : program.getListing().getInstructionAt(at);
        return next != null && C6000CallAnalyzer.baseName(next).equals("CPKT") ? next(program, next) : next;
    }

    private Effects effects(Address at) throws Exception {
        Effects known = effects.get(at);
        if (known != null) return known;
        Effects now = inputs.effects(at);
        if (now == null) throw new Refused("undecoded instruction at " + at);
        effects.put(at, now);
        return now;
    }

    /** Compare what every read sees, and the registers at the end, for one iteration count. */
    private void check(Loop loop, C6000LoopBuffer buffer, List<Address> first, Instruction after, int count)
            throws Exception {
        Source source = loop.source();
        List<Address> before = source.before(), repeated = source.repeated();
        // The buffer's own schedule, cycle zero after the SPLOOP packet.
        var events = new ArrayList<Event>();
        for (Address at : before) events.add(new Event(at, AFTER, -1));
        var issued = new ArrayList<Event>();
        java.util.function.Consumer<C6000LoopBuffer.Cycle> sink = cycle -> {
            for (var op : cycle.operations) {
                if (!op.idleOnly) issued.add(new Event(op.instruction.getMinAddress(), op.iteration, cycle.number));
            }
        };
        int limit = (count + 8) * 64;
        var samples = new int[1];                    // one per cycle
        // An exit between the stages is reached once more than the body is completed.
        int tests = loop.predicate() == null ? 0 : loop.exit() == null ? count : count + 1;
        int interval = buffer.initiationInterval();
        C6000LoopBuffer.ReplayResult result = loop.kind() == Kind.SPLOOPW
            ? buffer.replayWhileDetailed(0, limit, sink, () -> samples[0]++ / interval < tests - 1)
            : buffer.replayCountedDetailed(count - loop.extra(), limit, sink);
        // Each instruction runs once per iteration, and the setup once.
        var expected = new HashSet<String>();
        for (Address at : source.once()) expected.add(at + "#0");
        for (Address at : repeated) for (int i = 0; i < count; i++) expected.add(at + "#" + i);
        for (Address at : first) expected.add(at + "#" + count);
        var actual = new HashSet<String>();
        for (Event e : issued) {
            if (!actual.add(e.at() + "#" + e.iteration())) throw new Refused("instruction issued twice");
        }
        if (!actual.equals(expected)) throw new Refused("a mask suppresses part of an iteration");
        events.addAll(issued);

        var tail = new ArrayList<Address>();
        int time = result.firstPostBodyCycle, span = 1;
        int drained = result.cycles + 5;
        Address end = null;
        for (Instruction i = after; i != null && tail.size() < MAX_AFTER && time < drained; i = next(program, i)) {
            String op = C6000CallAnalyzer.baseName(i);
            if (op.startsWith("SP") && (op.startsWith("SPLOOP") || op.startsWith("SPMASK") || op.startsWith("SPKERNEL")) ||
                    op.equals("IDLE")) {
                if (time < result.cycles) throw new Refused("another loop starts during the drain");
                break;
            }
            Effects e = effects(i.getAddress());
            events.add(new Event(i.getAddress(), AFTER, time));
            tail.add(i.getAddress());
            span = Math.max(span, 1 + C6000CallAnalyzer.extraCycles(program, i));
            if (e.flow() && end == null) {
                Address window = C6000DelaySlots.windowEnd(program, i, TaskMonitor.DUMMY);
                end = window == null ? i.getMaxAddress() : window;
            }
            if (!C6000ExecutionPackets.parallelWithNext(program, i)) {
                time += span;
                span = 1;
                if (end != null && i.getMaxAddress().compareTo(end) >= 0) break;
            }
        }
        if (time < result.cycles) throw new Refused("code after the loop leaves during the drain");

        var hardware = new HashMap<Read, List<Write>>();
        var registers = hardware(loop, events, tests, hardware);
        // Without a known first test the ordinary loop could leave where the buffer finishes one iteration.
        if (!first.isEmpty() && !hardware.get(new Read(source.start().getAddress(), 0, SAMPLE)).isEmpty()) {
            throw new Refused("the first while test depends on the body");
        }
        var ordinary = new HashMap<Read, List<Write>>();
        var plain = new Plain(ordinary);
        for (Address at : before) plain.run(at, AFTER);
        for (Address at : source.once()) plain.once(at);
        for (int i = 0; i < count; i++) {
            for (int n = 0; n < repeated.size(); n++) {
                if (n == first.size() && n > 0) plain.sample(loop, i);
                plain.run(repeated.get(n), i);
            }
            if (loop.predicate() != null && (first.isEmpty() || first.size() == repeated.size())) plain.sample(loop, i);
        }
        for (Address at : first) plain.run(at, count);
        if (!first.isEmpty()) plain.sample(loop, count);
        for (Address at : tail) plain.run(at, AFTER);
        for (var entry : hardware.entrySet()) {
            List<Write> seen = ordinary.get(entry.getKey());
            if (!entry.getValue().equals(seen)) {
                Read r = entry.getKey();
                throw new Refused("count " + count + ": " + r.at() + " iteration " + r.iteration() + " register " +
                    (r.register() & 63) + " sees " + entry.getValue() + " in the buffer, " + seen + " in order");
            }
        }
        for (int r = 0; r < 64; r++) {
            if (!registers.get(r).equals(plain.now.get(r))) {
                throw new Refused("count " + count + ": register " + r + " ends as " + registers.get(r) + ", " + plain.now.get(r) + " in order");
            }
        }
    }

    private int word(Register register) {
        return inputs.word(register);
    }

    /** Reads see the writes that landed in an earlier cycle; returns the final registers. */
    private List<List<Write>> hardware(Loop loop, List<Event> events, int tests, Map<Read, List<Write>> reads)
            throws Exception {
        record Landing(int time, int register, Write write) { }
        var landings = new ArrayList<Landing>();
        for (Event event : events) {
            Effects e = effects(event.at());
            var write = new Write(event.at(), event.iteration(), e.guard() < 0);
            for (int r = e.writes().nextSetBit(0); r >= 0; r = e.writes().nextSetBit(r + 1)) {
                boolean late = e.delayed().get(r);
                if (late && e.split()) throw new Refused("split double-precision result");
                landings.add(new Landing(event.time() + (late ? e.delay() : 0), r, write));
            }
        }
        landings.sort(Comparator.comparingInt(Landing::time).thenComparing(l -> l.write().at()));
        var now = initial();
        var ordered = new ArrayList<>(events);
        ordered.sort(Comparator.comparingInt(Event::time));
        int landed = 0;
        int ii = (int) loop.source().start().getScalar(0).getUnsignedValue();
        int sample = 0;
        for (int i = 0; i <= ordered.size(); i++) {
            int time = i == ordered.size() ? Integer.MAX_VALUE : ordered.get(i).time();
            while (true) {
                // The while predicate is sampled three cycles before each stage boundary.
                int at = loop.predicate() == null || sample == tests ? Integer.MAX_VALUE : (sample + 1) * ii - 4;
                int next = landed == landings.size() ? Integer.MAX_VALUE : landings.get(landed).time();
                if (at <= next && at <= time && at != Integer.MAX_VALUE) {
                    reads.put(new Read(loop.source().start().getAddress(), sample++, SAMPLE), now.get(word(loop.predicate())));
                }
                else if (next < time) {
                    Landing l = landings.get(landed++);
                    if (landed < landings.size() && landings.get(landed).time() == l.time() &&
                            landings.get(landed).register() == l.register() &&
                            !exclusive(l.write().at(), landings.get(landed).write().at())) {
                        throw new Refused("two results land together");
                    }
                    apply(now, l.register(), l.write());
                }
                else break;
            }
            if (i == ordered.size()) break;
            Event event = ordered.get(i);
            Effects e = effects(event.at());
            if (e.lateReads()) throw new Refused("late double-precision operand");
            for (int r = e.reads().nextSetBit(0); r >= 0; r = e.reads().nextSetBit(r + 1)) {
                reads.put(new Read(event.at(), event.iteration(), r), now.get(r));
            }
            if (e.guard() >= 0) reads.put(new Read(event.at(), event.iteration(), GUARD + e.guard()), now.get(e.guard()));
        }
        return now;
    }

    private boolean exclusive(Address a, Address b) throws Exception {
        Effects x = effects(a), y = effects(b);
        return x.guard() >= 0 && x.guard() == y.guard() && x.inverted() != y.inverted();
    }

    private static List<List<Write>> initial() {
        var registers = new ArrayList<List<Write>>();
        for (int r = 0; r < 64; r++) registers.add(List.of());
        return registers;
    }

    /** Hidden registers hold nothing the loop can rely on. */
    private static List<List<Write>> stale() {
        var registers = new ArrayList<List<Write>>();
        for (int r = 0; r < 64; r++) registers.add(List.of(new Write(Address.NO_ADDRESS, r, true)));
        return registers;
    }

    private static void apply(List<List<Write>> registers, int register, Write write) {
        registers.set(register, chain(write, registers.get(register)));
    }

    private static List<Write> chain(Write write, List<Write> old) {
        if (write.certain()) return List.of(write);
        var chain = new ArrayList<Write>();
        chain.add(write);
        chain.addAll(old);
        return chain;
    }

    /** The p-code in address order, with the parallel-input and result-timing marks it carries. */
    private final class Plain {
        final List<List<Write>> now = initial(), prior = stale(), next = stale();
        final Map<Read, List<Write>> reads;

        Plain(Map<Read, List<Write>> reads) { this.reads = reads; }

        /** Read the while predicate where the ordinary loop tests it. */
        void sample(Loop loop, int iteration) {
            reads.put(new Read(loop.source().start().getAddress(), iteration, SAMPLE), now.get(word(loop.predicate())));
        }

        /** Setup runs before the loop, without marks. */
        void once(Address at) throws Exception {
            Effects e = effects(at);
            for (int r = e.reads().nextSetBit(0); r >= 0; r = e.reads().nextSetBit(r + 1)) {
                reads.put(new Read(at, 0, r), now.get(r));
            }
            if (e.guard() >= 0) reads.put(new Read(at, 0, GUARD + e.guard()), now.get(e.guard()));
            var write = new Write(at, 0, e.guard() < 0);
            for (int r = e.writes().nextSetBit(0); r >= 0; r = e.writes().nextSetBit(r + 1)) apply(now, r, write);
        }

        void run(Address at, int iteration) throws Exception {
            Effects e = effects(at);
            Instruction instruction = listing.getInstructionAt(at);
            int save = field(instruction, "c_in_save"), mode = field(instruction, "c_in_read");
            int saved = field(instruction, "c_in_save_reg"), borrowed = field(instruction, "c_in_read_reg");
            boolean late = field(instruction, "c_in_late") != 0;
            for (int r = saved; r < saved + save; r++) prior.set(r, now.get(r));
            int guard = e.guard();
            if (guard >= 0) {
                reads.put(new Read(at, iteration, GUARD + guard),
                    field(instruction, "c_in_guard") != 0 ? prior.get(guard) : now.get(guard));
            }
            var written = new ArrayList<List<Write>>();
            int words = mode == 2 ? 2 : mode == 0 ? 0 : 1;
            Write load = late ? now.get(borrowed).get(0) : null;
            for (int r = borrowed; r < borrowed + words; r++) {
                written.add(now.get(r));
                now.set(r, prior.get(r));
            }
            for (int r = e.reads().nextSetBit(0); r >= 0; r = e.reads().nextSetBit(r + 1)) {
                reads.put(new Read(at, iteration, r), now.get(r));
            }
            var write = new Write(at, iteration, guard < 0);
            boolean hold = field(instruction, "c_out_hold") != 0;
            for (int r = e.writes().nextSetBit(0); r >= 0; r = e.writes().nextSetBit(r + 1)) {
                if (hold && e.delayed().get(r)) {
                    boolean conditional = field(instruction, "c_out_hold_if") != 0;
                    next.set(r, conditional ? List.of(write) : chain(write, now.get(r)));
                }
                else if (late && r == borrowed) {
                    var below = new ArrayList<>(now.get(r));
                    below.remove(load);
                    now.set(r, chain(load, chain(write, below)));
                }
                else apply(now, r, write);
            }
            if (mode == 1 || mode == 2) for (int i = 0; i < words; i++) now.set(borrowed + i, written.get(i));
            if (field(instruction, "c_out_land") != 0) {
                for (int r = borrowed; r <= borrowed + field(instruction, "c_out_land_pair"); r++) {
                    if (field(instruction, "c_out_land_if") == 0) now.set(r, next.get(r));
                    else now.set(r, chain(next.get(r).get(0), now.get(r)));
                }
            }
        }

        private int field(Instruction instruction, String name) {
            return C6000PacketInputs.field(instruction, name);
        }
    }
}
