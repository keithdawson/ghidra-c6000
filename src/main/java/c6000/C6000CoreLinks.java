// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.*;
import java.util.regex.Pattern;
import ghidra.app.decompiler.*;
import ghidra.pcode.opbehavior.*;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Handoffs between an ARM program and a DSP program that talk through TI DSPLink: the start of the DSP and the
 * buffers passed over numbered channels. Reads both programs and changes neither.
 *
 * ARM code names a channel by number (CHNL_issue, CHNL_reclaim). DSP code opens a DSP/BIOS stream whose device name
 * ends in that number (SIO_create "/dio_dsplink0") and keeps the returned handle, so each stream call is matched to
 * its channel through the place the handle is stored.
 */
public final class C6000CoreLinks {
    public enum Direction { TO_DSP, TO_ARM }
    public enum Confidence { CERTAIN, LIKELY }

    /** A call on one core that sends or receives. */
    public record Endpoint(Address address, String function, String call) {}
    public record Link(String handoff, Direction direction, Endpoint arm, Endpoint dsp, Confidence confidence, String reason) {}
    public record Result(List<Link> links, List<String> notes, C6000CoreMap map) {}

    private static final Pattern CHANNEL_NAME = Pattern.compile("/\\S*dsplink(\\d+)");
    private static final int DECOMPILE_SECONDS = 60;
    private static final int DSP_INPUT = 0, DSP_OUTPUT = 1; // DEV_INPUT and DEV_OUTPUT in DSP/BIOS dev.h

    private C6000CoreLinks() {}

    public static boolean isArm(Program program) {
        return program != null && program.getLanguage().getProcessor().toString().equals("ARM");
    }

    public static Result find(Program arm, Program dsp, TaskMonitor monitor) throws CancelledException {
        if (!isArm(arm) || !C6000PacketContext.isC6000(dsp))
            throw new IllegalArgumentException("Choose one ARM program and one C6000 program");
        var links = new ArrayList<Link>();
        var notes = new ArrayList<String>();
        monitor.setMessage("Reading the memory map");
        var map = C6000CoreMap.find(arm, dsp, monitor);

        monitor.setMessage("Reading ARM channel calls");
        var armCalls = calls(arm, Set.of("PROC_start", "CHNL_issue", "CHNL_reclaim"), monitor);
        starts(arm, dsp, armCalls, links, notes);

        monitor.setMessage("Reading DSP stream calls");
        var dspCalls = calls(dsp, Set.of("SIO_create", "SIO_issue", "SIO_reclaim", "SIO_put", "SIO_get"), monitor);
        channels(arm, armCalls, dsp, dspCalls, links, notes);
        return new Result(List.copyOf(links), List.copyOf(notes), map);
    }

    // ---- Matching ----

    private static void starts(Program arm, Program dsp, List<Call> armCalls, List<Link> links, List<String> notes) {
        var starts = armCalls.stream().filter(c -> c.name.equals("PROC_start")).toList();
        if (starts.isEmpty()) return;
        Function entry = entry(dsp);
        if (entry == null) { notes.add("The DSP program has no single entry point, so PROC_start is not linked."); return; }
        var target = new Endpoint(entry.getEntryPoint(), entry.getName(), "entry point");
        for (Call call : starts)
            links.add(new Link("DSP start", Direction.TO_DSP, call.endpoint(), target, Confidence.LIKELY,
                "PROC_start runs whichever program was loaded; assumes that is " + dsp.getName()));
    }

    private static Function entry(Program dsp) {
        for (String name : List.of("_c_int00", "c_int00"))
            for (Symbol symbol : dsp.getSymbolTable().getGlobalSymbols(name)) {
                Function function = dsp.getFunctionManager().getFunctionAt(symbol.getAddress());
                if (function != null) return function;
            }
        Function only = null;
        for (Address address : dsp.getSymbolTable().getExternalEntryPointIterator()) {
            Function function = dsp.getFunctionManager().getFunctionAt(address);
            if (function == null) continue;
            if (only != null) return null;
            only = function;
        }
        return only;
    }

    private record Stream(int channel, int mode) {}

    private static void channels(Program arm, List<Call> armCalls, Program dsp, List<Call> dspCalls, List<Link> links, List<String> notes) {
        var byHandle = new HashMap<String, Set<Stream>>();
        var byCreate = new HashMap<Address, Stream>();
        var streams = new TreeMap<Integer, Set<Stream>>();
        int unknownStreams = 0;
        for (Call call : dspCalls) {
            if (!call.name.equals("SIO_create")) continue;
            var channel = channelName(dsp, call.argument(0));
            if (channel.isEmpty()) continue; // a stream on some other device
            // Without a prototype the decompiler often drops arguments after the first; look for the register itself.
            Long mode = constant(call.argument(1));
            if (call.argument(1) == null) mode = passedConstant(dsp, call.at, dsp.getRegister("B4"));
            if (mode == null || mode != DSP_INPUT && mode != DSP_OUTPUT) { unknownStreams++; continue; }
            var stream = new Stream(channel.getAsInt(), mode.intValue());
            byCreate.put(call.at, stream);
            streams.computeIfAbsent(stream.channel, k -> new HashSet<>()).add(stream);
            for (String place : storedAt(call.op.getOutput())) byHandle.computeIfAbsent(place, k -> new HashSet<>()).add(stream);
        }

        var dspEnds = new TreeMap<Integer, List<DspEnd>>();
        for (Call call : dspCalls) {
            boolean receives = call.name.equals("SIO_reclaim") || call.name.equals("SIO_get");
            boolean sends = call.name.equals("SIO_issue") || call.name.equals("SIO_put");
            if (!receives && !sends) continue;
            var direct = createdBy(call.argument(0), byCreate);
            String place = direct == null ? loadedFrom(call.argument(0)) : null;
            var candidates = direct != null ? Set.of(direct) : byHandle.getOrDefault(place, Set.of());
            if (candidates.size() != 1) { unknownStreams++; continue; }
            var stream = candidates.iterator().next();
            // Issue on an input stream hands over an empty buffer; reclaim on an output stream takes one back.
            if (receives != (stream.mode == DSP_INPUT)) continue;
            boolean certain = direct != null || place.startsWith("global");
            dspEnds.computeIfAbsent(stream.channel, k -> new ArrayList<>()).add(new DspEnd(call, stream, certain));
        }
        if (unknownStreams > 0) notes.add(plural(unknownStreams, "DSP stream call") + " could not be tied to a channel.");

        int unknownChannels = 0;
        var unmatched = new TreeSet<Integer>();
        for (Call call : armCalls) {
            if (call.name.equals("PROC_start")) continue;
            Long number = call.argument(1) == null ? passedConstant(arm, call.at, arm.getRegister("r1")) : constant(call.argument(1));
            if (number == null) { unknownChannels++; continue; }
            int channel = number.intValue();
            var ends = dspEnds.get(channel);
            if (ends == null) { unmatched.add(channel); continue; }
            for (DspEnd end : ends) {
                boolean toDsp = end.stream.mode == DSP_INPUT;
                if (toDsp != call.name.equals("CHNL_issue")) continue;
                links.add(new Link("Channel " + channel, toDsp ? Direction.TO_DSP : Direction.TO_ARM,
                    call.endpoint(), end.call.endpoint(), end.certain ? Confidence.CERTAIN : Confidence.LIKELY,
                    end.certain ? "Same channel number on both sides"
                        : "Same channel number; the DSP stream is matched by the structure field that holds it"));
            }
        }
        if (unknownChannels > 0) notes.add(plural(unknownChannels, "ARM channel call") + " could not be tied to a channel number.");
        for (int channel : unmatched) notes.add("ARM code uses channel " + channel + ", but no DSP stream call was found for it.");
    }

    private record DspEnd(Call call, Stream stream, boolean certain) {}

    private static String plural(int count, String noun) { return count + " " + noun + (count == 1 ? "" : "s"); }

    // ---- Calls and their arguments ----

    private record Call(String name, Address at, String function, PcodeOp op) {
        /** Null when the decompiler did not recover this argument. */
        Varnode argument(int index) { return index + 1 < op.getNumInputs() ? op.getInput(index + 1) : null; }
        Endpoint endpoint() { return new Endpoint(at, function, name); }
    }

    /** TI's COFF compiler puts an underscore before every C name. */
    private static String cName(String name) { return name.startsWith("_") ? name.substring(1) : name; }

    private static List<Call> calls(Program program, Set<String> names, TaskMonitor monitor) throws CancelledException {
        var targets = new HashMap<Address, String>();
        for (Function function : program.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            add(function, names, targets);
        }
        for (Function function : program.getFunctionManager().getExternalFunctions()) add(function, names, targets);
        var callers = new TreeMap<Address, Function>();
        for (Address target : targets.keySet())
            for (Reference reference : program.getReferenceManager().getReferencesTo(target)) {
                Function caller = program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
                if (caller != null && !targets.containsKey(caller.getEntryPoint())) callers.put(caller.getEntryPoint(), caller);
            }
        var found = new ArrayList<Call>();
        if (callers.isEmpty()) return found;
        var decompiler = new DecompInterface();
        try {
            decompiler.toggleCCode(false);
            decompiler.openProgram(program);
            for (Function caller : callers.values()) {
                monitor.checkCancelled();
                var high = decompiler.decompileFunction(caller, DECOMPILE_SECONDS, monitor).getHighFunction();
                if (high == null) continue;
                for (var ops = high.getPcodeOps(); ops.hasNext();) {
                    PcodeOp op = ops.next();
                    if (op.getOpcode() != PcodeOp.CALL) continue;
                    String name = targets.get(op.getInput(0).getAddress());
                    if (name != null) found.add(new Call(name, op.getSeqnum().getTarget(), caller.getName(), op));
                }
            }
        } finally { decompiler.dispose(); }
        found.sort(Comparator.comparing(Call::at));
        return found;
    }

    private static void add(Function function, Set<String> names, Map<Address, String> targets) {
        Function real = function.isThunk() ? function.getThunkedFunction(true) : function;
        String name = names.contains(real.getName()) ? real.getName() : cName(real.getName());
        if (names.contains(name)) targets.put(function.getEntryPoint(), name);
    }

    // ---- Following values through the decompiler's data flow ----

    private static Varnode source(Varnode value) {
        for (int step = 0; value != null && step < 32; step++) {
            PcodeOp from = value.getDef();
            if (value.isConstant() || from == null) return value;
            switch (from.getOpcode()) {
                case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT -> value = from.getInput(0);
                default -> { return value; }
            }
        }
        return value;
    }

    private static Long constant(Varnode value) {
        value = source(value);
        return value != null && value.isConstant() ? value.getOffset() : null;
    }

    /** A constant pointer, which the decompiler writes as a constant or as PTRSUB(0, offset). */
    private static Long pointer(Varnode value) {
        value = source(value);
        if (value == null) return null;
        if (value.isConstant()) return value.getOffset();
        PcodeOp from = value.getDef();
        if (from == null || from.getOpcode() != PcodeOp.PTRSUB) return null;
        Long base = constant(from.getInput(0)), offset = constant(from.getInput(1));
        return base == null || offset == null ? null : base + offset;
    }

    /** The constant a call passes in this register, if the straight code before it (or its delay slots) sets one. */
    private static Long passedConstant(Program program, Address call, Register register) {
        Instruction at = program.getListing().getInstructionAt(call);
        if (at == null || register == null) return null;
        var before = new ArrayDeque<Instruction>(); // latest first
        before.push(at);
        for (var slot = at.getNext(); slot != null && slot.isInDelaySlot(); slot = slot.getNext()) before.push(slot);
        while (!before.isEmpty()) {
            var instruction = before.pop();
            var written = writes(instruction, register);
            if (written.isPresent()) return written.get().value;
            if (!before.isEmpty()) continue;
            if (program.getReferenceManager().getReferencesTo(instruction.getAddress()).hasNext()) return null;
            var previous = instruction.getPrevious();
            if (previous == null || !previous.getMaxAddress().next().equals(instruction.getAddress()) ||
                previous.isInDelaySlot() || !previous.getFlowType().isFallthrough()) return null;
            before.push(previous);
        }
        return null;
    }

    private record Written(Long value) {}

    /** Empty if the instruction leaves the register alone; a null value if it writes something other than one constant. */
    private static Optional<Written> writes(Instruction instruction, Register register) {
        var known = new HashMap<Varnode, Long>();
        boolean conditional = false, written = false;
        Long value = null;
        for (PcodeOp op : instruction.getPcode()) {
            // Every instruction tests its condition; for an unconditional one the test is constant.
            if (op.getOpcode() == PcodeOp.CBRANCH && !Long.valueOf(0).equals(value(op.getInput(1), known))) conditional = true;
            Varnode out = op.getOutput();
            if (out == null) continue;
            Long constant = evaluate(op, known);
            known.put(out, constant);
            if (!out.isRegister()) continue;
            long start = register.getAddress().getOffset(), end = start + register.getMinimumByteSize();
            if (out.getOffset() >= end || out.getOffset() + out.getSize() <= start) continue;
            boolean whole = out.getOffset() == start && out.getSize() == register.getMinimumByteSize();
            value = whole ? constant : null;
            written = true;
        }
        return written ? Optional.of(new Written(conditional ? null : value)) : Optional.empty();
    }

    private static Long value(Varnode input, Map<Varnode, Long> known) {
        return input.isConstant() ? Long.valueOf(input.getOffset()) : known.get(input);
    }

    /** The result of an operation on constants, or null. */
    private static Long evaluate(PcodeOp op, Map<Varnode, Long> known) {
        for (Varnode input : op.getInputs()) if (value(input, known) == null) return null;
        int out = op.getOutput().getSize(), in = op.getInput(0).getSize();
        return switch (OpBehaviorFactory.getOpBehavior(op.getOpcode())) {
            case UnaryOpBehavior unary when op.getNumInputs() == 1 -> unary.evaluateUnary(out, in, value(op.getInput(0), known));
            case BinaryOpBehavior binary when op.getNumInputs() == 2 ->
                binary.evaluateBinary(out, in, value(op.getInput(0), known), value(op.getInput(1), known));
            case null, default -> null;
        };
    }

    private static OptionalInt channelName(Program program, Varnode argument) {
        Long offset = pointer(argument);
        if (offset == null) return OptionalInt.empty();
        var text = new StringBuilder();
        try {
            Address at = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
            for (int i = 0; i < 64; i++) {
                byte c = program.getMemory().getByte(at.add(i));
                if (c == 0) {
                    var match = CHANNEL_NAME.matcher(text);
                    return match.matches() ? OptionalInt.of(Integer.parseInt(match.group(1))) : OptionalInt.empty();
                }
                text.append((char) (c & 0xff));
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException | NumberFormatException notAName) { return OptionalInt.empty(); }
        return OptionalInt.empty();
    }

    /** The stream, when the handle comes straight from an SIO_create call in the same function. */
    private static Stream createdBy(Varnode handle, Map<Address, Stream> created) {
        handle = source(handle);
        PcodeOp from = handle == null ? null : handle.getDef();
        return from != null && from.getOpcode() == PcodeOp.CALL ? created.get(from.getSeqnum().getTarget()) : null;
    }

    /** Names a memory location: a fixed address, or an offset from some pointer. */
    private static String place(Varnode pointer) {
        Long fixed = pointer(pointer);
        if (fixed != null) return "global " + Long.toHexString(fixed);
        long offset = 0;
        for (int step = 0; step < 32; step++) {
            pointer = source(pointer);
            PcodeOp from = pointer == null ? null : pointer.getDef();
            if (from == null) break;
            if (from.getOpcode() == PcodeOp.PTRSUB || from.getOpcode() == PcodeOp.INT_ADD) {
                Long added = constant(from.getInput(1));
                if (added == null) break;
                offset += added;
            } else if (from.getOpcode() == PcodeOp.PTRADD) {
                Long index = constant(from.getInput(1)), size = constant(from.getInput(2));
                if (index == null || size == null) break;
                offset += index * size;
            } else if (from.getOpcode() != PcodeOp.INT_AND || !Long.valueOf(0xfffffffcL).equals(constant(from.getInput(1)))) {
                break; // C6000 word loads clear the low address bits; that mask is skipped
            }
            pointer = from.getInput(0);
        }
        return "field " + Long.toHexString(offset);
    }

    private static String loadedFrom(Varnode handle) {
        handle = source(handle);
        if (handle == null) return null;
        if (handle.isAddress() && !handle.isUnique() && !handle.isRegister()) return "global " + Long.toHexString(handle.getOffset());
        PcodeOp from = handle.getDef();
        return from != null && from.getOpcode() == PcodeOp.LOAD ? place(from.getInput(1)) : null;
    }

    private static Set<String> storedAt(Varnode handle) {
        var places = new HashSet<String>();
        var pending = new ArrayDeque<Varnode>();
        var seen = new HashSet<Varnode>();
        if (handle != null) pending.add(handle);
        while (!pending.isEmpty()) {
            Varnode value = pending.remove();
            if (!seen.add(value)) continue;
            if (value.isAddress() && !value.isUnique() && !value.isRegister()) places.add("global " + Long.toHexString(value.getOffset()));
            for (var uses = value.getDescendants(); uses != null && uses.hasNext();) {
                PcodeOp use = uses.next();
                switch (use.getOpcode()) {
                    case PcodeOp.COPY, PcodeOp.CAST -> pending.add(use.getOutput());
                    case PcodeOp.STORE -> {
                        if (use.getInput(2) == value) { String place = place(use.getInput(1)); if (place != null) places.add(place); }
                    }
                    default -> { }
                }
            }
        }
        return places;
    }
}
