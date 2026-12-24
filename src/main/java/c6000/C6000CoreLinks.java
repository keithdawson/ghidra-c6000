// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import c6000.C6000CoreCode.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Handoffs between an ARM program and a DSP program that talk through TI DSPLink: the start of the DSP, the
 * buffers passed over numbered channels, and the messages passed through named queues. Reads both programs and changes neither.
 *
 * ARM code names a channel by number (CHNL_issue, CHNL_reclaim). DSP code opens a DSP/BIOS stream whose device name
 * ends in that number (SIO_create "/dio_dsplink0") and keeps the returned handle, so each stream call is matched to
 * its channel through the place the handle is stored.
 *
 * Message queues have the same names on both cores. The receiver creates one (MSGQ_open) and the sender looks it up
 * (MSGQ_locate); each keeps the queue number in a variable, which ties its MSGQ_get or MSGQ_put calls to the name.
 * Codec Engine calls the same operations Comm_create, Comm_locate, Comm_get and Comm_put.
 */
public final class C6000CoreLinks {
    public enum Direction { TO_DSP, TO_ARM }
    public enum Confidence { CERTAIN, LIKELY }

    /** A call on one core that sends or receives. */
    public record Endpoint(Address address, String function, String call) {}
    public record Link(String handoff, Direction direction, Endpoint arm, Endpoint dsp, Confidence confidence, String reason,
            List<Use> armUses, List<Use> dspUses) {
        Link(String handoff, Direction direction, Endpoint arm, Endpoint dsp, Confidence confidence, String reason) {
            this(handoff, direction, arm, dsp, confidence, reason, List.of(), List.of());
        }
    }
    public enum Access { READS, WRITES, PASSES }
    /** Code that fills or reads the buffer a link passes, on the side that does so; or that passes it to a function not followed. */
    public record Use(Address address, String function, Access access, String how) {}
    public record Result(List<Link> links, List<String> notes, C6000CoreMap map) {}

    private static final Pattern CHANNEL_NAME = Pattern.compile("/\\S*dsplink(\\d+)");
    private static final int DSP_INPUT = 0, DSP_OUTPUT = 1; // DEV_INPUT and DEV_OUTPUT in DSP/BIOS dev.h
    private static final int MAX_LISTED = 6;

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

        try (var armCode = new C6000CoreCode(arm, monitor); var dspCode = new C6000CoreCode(dsp, monitor)) {
            monitor.setMessage("Reading ARM channel calls");
            var armCalls = armCode.calls(Set.of("PROC_start", "CHNL_issue", "CHNL_reclaim"), monitor);
            starts(dsp, armCalls, links, notes);

            monitor.setMessage("Reading DSP stream calls");
            var dspCalls = dspCode.calls(Set.of("SIO_create", "SIO_issue", "SIO_reclaim", "SIO_put", "SIO_get"), monitor);
            var ends = channels(armCode, armCalls, dspCode, dspCalls, links, notes, monitor);

            monitor.setMessage("Reading message queue calls");
            var armQueues = new Queues(armCode, "ARM", notes, monitor);
            var dspQueues = new Queues(dspCode, "DSP", notes, monitor);
            queues(armQueues, dspQueues, Direction.TO_DSP, ends, links, notes);
            queues(dspQueues, armQueues, Direction.TO_ARM, ends, links, notes);

            monitor.setMessage("Following the buffers");
            var buffers = new C6000CoreBuffers(armCode, monitor);
            var dspBuffers = new C6000CoreBuffers(dspCode, monitor);
            for (int i = 0; i < links.size(); i++) {
                Link link = links.get(i);
                Call armCall = ends.arm.get(link.arm.address), dspCall = ends.dsp.get(link.dsp.address);
                if (armCall == null || dspCall == null) continue;
                boolean toDsp = link.direction == Direction.TO_DSP;
                links.set(i, new Link(link.handoff, link.direction, link.arm, link.dsp, link.confidence, link.reason,
                    buffers.uses(armCall, toDsp ? Access.WRITES : Access.READS), dspBuffers.uses(dspCall, toDsp ? Access.READS : Access.WRITES)));
            }
            var failures = new ArrayList<>(armCode.failures);
            failures.addAll(dspCode.failures);
            if (!failures.isEmpty()) notes.add("Not searched, because they do not decompile: " + String.join(", ", failures) + ".");
        }
        return new Result(List.copyOf(links), List.copyOf(notes), map);
    }

    // ---- Matching ----

    private static void starts(Program dsp, List<Call> armCalls, List<Link> links, List<String> notes) {
        var starts = armCalls.stream().filter(c -> c.name().equals("PROC_start")).toList();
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

    private record Ends(Map<Address, Call> arm, Map<Address, Call> dsp) {}

    private static Ends channels(C6000CoreCode arm, List<Call> armCalls, C6000CoreCode dsp, List<Call> dspCalls, List<Link> links,
            List<String> notes, TaskMonitor monitor) throws CancelledException {
        var byHandle = new HashMap<Place, Set<Stream>>();
        var byCreate = new HashMap<Address, Stream>();
        var streams = new TreeMap<Integer, Set<Stream>>();
        var unknownStreams = new ArrayList<Call>();
        for (Call call : dspCalls) {
            if (!call.name().equals("SIO_create")) continue;
            var channel = channelName(dsp, call.argument(0));
            if (channel.isEmpty()) continue; // a stream on some other device
            Long mode = dsp.constant(call.argument(1));
            if (mode == null || mode != DSP_INPUT && mode != DSP_OUTPUT) { unknownStreams.add(call); continue; }
            var stream = new Stream(channel.getAsInt(), mode.intValue());
            byCreate.put(call.at(), stream);
            streams.computeIfAbsent(stream.channel, k -> new HashSet<>()).add(stream);
            for (Place place : storedAt(dsp, call.op().getOutput())) byHandle.computeIfAbsent(place, k -> new HashSet<>()).add(stream);
        }

        var dspEnds = new TreeMap<Integer, List<DspEnd>>();
        for (Call call : dspCalls) {
            boolean receives = call.name().equals("SIO_reclaim") || call.name().equals("SIO_get");
            boolean sends = call.name().equals("SIO_issue") || call.name().equals("SIO_put");
            if (!receives && !sends) continue;
            var ends = new HashMap<Stream, Boolean>();
            for (var given : dsp.given(Collections.singletonList(call.argument(0)), monitor)) {
                var direct = createdBy(given.get(0), byCreate);
                Place place = direct == null ? loadedFrom(dsp, given.get(0)) : null;
                var candidates = direct != null ? Set.of(direct) : byHandle.getOrDefault(place, Set.of());
                if (candidates.size() == 1)
                    ends.merge(candidates.iterator().next(), direct != null || place.kind() == Kind.GLOBAL || place.kind() == Kind.DATA_PAGE, Boolean::logicalOr);
            }
            if (ends.isEmpty()) unknownStreams.add(call);
            ends.forEach((stream, certain) -> {
                // Issue on an input stream hands over an empty buffer; reclaim on an output stream takes one back.
                if (receives == (stream.mode == DSP_INPUT)) dspEnds.computeIfAbsent(stream.channel, k -> new ArrayList<>()).add(new DspEnd(call, stream, certain));
            });
        }
        if (!unknownStreams.isEmpty()) notes.add(untied(unknownStreams, "DSP stream call", "channel"));

        var found = new Ends(new HashMap<>(), new HashMap<>());
        var unknownChannels = new ArrayList<Call>();
        var unmatched = new TreeSet<Integer>();
        for (Call call : armCalls) {
            if (call.name().equals("PROC_start")) continue;
            var channels = new TreeSet<Integer>();
            for (var given : arm.given(Collections.singletonList(call.argument(1)), monitor)) {
                Long number = arm.constant(given.get(0));
                if (number != null) channels.add(number.intValue());
            }
            if (channels.isEmpty()) unknownChannels.add(call);
            for (int channel : channels) if (!dspEnds.containsKey(channel)) unmatched.add(channel);
            for (int channel : channels) for (DspEnd end : dspEnds.getOrDefault(channel, List.of())) {
                boolean toDsp = end.stream.mode == DSP_INPUT;
                if (toDsp != call.name().equals("CHNL_issue")) continue;
                found.arm.put(call.at(), call);found.dsp.put(end.call.at(), end.call);
                links.add(new Link("Channel " + channel, toDsp ? Direction.TO_DSP : Direction.TO_ARM,
                    call.endpoint(), end.call.endpoint(), end.certain ? Confidence.CERTAIN : Confidence.LIKELY,
                    end.certain ? "Same channel number on both sides"
                        : "Same channel number; the DSP stream is matched by the structure field that holds it"));
            }
        }
        if (!unknownChannels.isEmpty()) notes.add(untied(unknownChannels, "ARM channel call", "channel number"));
        for (int channel : unmatched) notes.add("ARM code uses channel " + channel + ", but no DSP stream call was found for it.");
        return found;
    }

    private record DspEnd(Call call, Stream stream, boolean certain) {}

    private static String untied(List<Call> calls, String what, String to) {
        return plural(calls.size(), what) + " could not be tied to a " + to + ": "
            + calls.stream().limit(MAX_LISTED).map(c -> c.name() + " at " + c.at() + " in " + c.caller().getName()).collect(Collectors.joining(", "))
            + (calls.size() > MAX_LISTED ? " and others." : ".");
    }

    private static String plural(int count, String noun) { return count + " " + noun + (count == 1 ? "" : "s"); }

    // ---- Message queues ----

    private record QueueEnd(Call call, boolean certain) {}

    /** One program's message queue calls, by queue name. */
    private static final class Queues {
        private static final Set<String> OPEN = Set.of("MSGQ_open", "Comm_create"), LOCATE = Set.of("MSGQ_locate", "Comm_locate"),
            PUT = Set.of("MSGQ_put", "Comm_put"), GET = Set.of("MSGQ_get", "Comm_get");
        final Map<String, List<QueueEnd>> sends = new TreeMap<>(), receives = new TreeMap<>();
        /** The calls that look up another program's queue, and those that create one. */
        final Map<String, List<Call>> locates = new TreeMap<>(), opens = new TreeMap<>();
        final String core;

        Queues(C6000CoreCode code, String core, List<String> notes, TaskMonitor monitor) throws CancelledException {
            this.core = core;
            var opened = new HashMap<Place, Set<String>>();
            var located = new HashMap<Place, Set<String>>();
            var names = new HashSet<String>();
            for (var set : List.of(OPEN, LOCATE, PUT, GET)) names.addAll(set);
            var calls = code.calls(names, monitor);
            for (Call call : calls) {
                boolean opens = OPEN.contains(call.name());
                if (!opens && !LOCATE.contains(call.name())) continue;
                for (var given : code.given(Arrays.asList(call.argument(0), call.argument(1)), monitor)) {
                    String name = code.text(given.get(0));
                    if (name == null) continue;
                    var named = (opens ? this.opens : locates).computeIfAbsent(name, k -> new ArrayList<>());
                    if (!named.contains(call)) named.add(call);
                    Varnode queue = given.get(1);
                    if (queue == null) continue;
                    Place place = code.place(queue, queue.getHigh().getHighFunction()).anyBase();
                    (opens ? opened : located).computeIfAbsent(place, k -> new HashSet<>()).add(name);
                }
            }
            var unknown = new ArrayList<Call>();
            for (Call call : calls) {
                boolean sends = PUT.contains(call.name());
                if (!sends && !GET.contains(call.name())) continue;
                var ends = new TreeMap<String, Boolean>();
                for (var given : code.given(Collections.singletonList(call.argument(0)), monitor)) {
                    Place place = loadedFrom(code, given.get(0));
                    var candidates = (sends ? located : opened).getOrDefault(place, Set.of());
                    if (candidates.size() == 1) ends.merge(candidates.iterator().next(), place.kind() != Kind.FIELD, Boolean::logicalOr);
                }
                if (ends.isEmpty()) unknown.add(call);
                ends.forEach((name, certain) -> (sends ? this.sends : receives).computeIfAbsent(name, k -> new ArrayList<>()).add(new QueueEnd(call, certain)));
            }
            if (!unknown.isEmpty()) notes.add(untied(unknown, core + " message call", "queue name"));
        }
    }

    private static void queues(Queues from, Queues to, Direction direction, Ends ends, List<Link> links, List<String> notes) {
        boolean toDsp = direction == Direction.TO_DSP;
        // Without both message calls, the calls that name the queue still show where each core uses it.
        var named = new HashSet<String>();
        for (var located : from.locates.entrySet()) {
            String name = located.getKey();
            if (from.sends.containsKey(name) && to.receives.containsKey(name)) continue;
            for (Call locate : located.getValue())
                for (Call open : to.opens.getOrDefault(name, List.of())) {
                    named.add(name);
                    links.add(new Link("Queue " + name, direction, (toDsp ? locate : open).endpoint(), (toDsp ? open : locate).endpoint(),
                        Confidence.CERTAIN, "Same queue name on both sides; not every call that sends or receives its messages was found"));
                }
        }
        for (var sent : from.sends.entrySet()) {
            String name = sent.getKey();
            var receives = to.receives.get(name);
            if (receives == null) {
                if (!named.contains(name)) notes.add(from.core + " code sends to queue " + name + ", but no " + to.core + " code that receives from it was found.");
                continue;
            }
            for (QueueEnd send : sent.getValue())
                for (QueueEnd receive : receives) {
                    Call arm = toDsp ? send.call : receive.call, dsp = toDsp ? receive.call : send.call;
                    boolean certain = send.certain && receive.certain;
                    ends.arm.put(arm.at(), arm);ends.dsp.put(dsp.at(), dsp);
                    links.add(new Link("Queue " + name, direction, arm.endpoint(), dsp.endpoint(),
                        certain ? Confidence.CERTAIN : Confidence.LIKELY, certain ? "Same queue name on both sides"
                            : "Same queue name; the queue is matched by the structure field that holds it"));
                }
        }
        for (String name : to.receives.keySet())
            if (!from.sends.containsKey(name) && !named.contains(name))
                notes.add(to.core + " code receives from queue " + name + ", but no " + from.core + " code that sends to it was found.");
    }

    // ---- Streams ----

    private static OptionalInt channelName(C6000CoreCode code, Varnode argument) {
        String text = code.text(argument);
        var match = text == null ? null : CHANNEL_NAME.matcher(text);
        try { return match != null && match.matches() ? OptionalInt.of(Integer.parseInt(match.group(1))) : OptionalInt.empty(); }
        catch (NumberFormatException tooLong) { return OptionalInt.empty(); }
    }

    /** The stream, when the handle comes straight from an SIO_create call in the same function. */
    private static Stream createdBy(Varnode handle, Map<Address, Stream> created) {
        handle = C6000CoreCode.source(handle);
        PcodeOp from = handle == null ? null : handle.getDef();
        return from != null && from.getOpcode() == PcodeOp.CALL ? created.get(from.getSeqnum().getTarget()) : null;
    }

    /** Where a handle was loaded from. */
    private static Place loadedFrom(C6000CoreCode code, Varnode handle) {
        handle = C6000CoreCode.source(handle);
        if (handle == null) return null;
        var high = handle.getHigh().getHighFunction();
        PcodeOp from = handle.getDef();
        return from != null && from.getOpcode() == PcodeOp.LOAD ? code.place(from.getInput(1), high).anyBase()
            : C6000CoreCode.storage(handle, high);
    }

    /**
     * Where a handle is kept. One function opens the streams and others use them, so a structure field counts as the
     * same in all of them, whatever pointer it is reached through.
     */
    private static Set<Place> storedAt(C6000CoreCode code, Varnode handle) {
        var places = new HashSet<Place>();
        var pending = new ArrayDeque<Varnode>();
        var seen = new HashSet<Varnode>();
        if (handle != null) pending.add(handle);
        while (!pending.isEmpty()) {
            Varnode value = pending.remove();
            if (!seen.add(value)) continue;
            var high = value.getHigh().getHighFunction();
            Place own = C6000CoreCode.storage(value, high);
            if (own != null) places.add(own);
            for (var uses = value.getDescendants(); uses != null && uses.hasNext();) {
                PcodeOp use = uses.next();
                switch (use.getOpcode()) {
                    case PcodeOp.COPY, PcodeOp.CAST -> pending.add(use.getOutput());
                    // A global keeps its value across a call that might change it; its first store shows only here.
                    case PcodeOp.INDIRECT -> { if (use.getInput(0) == value) pending.add(use.getOutput()); }
                    case PcodeOp.STORE -> { if (use.getInput(2) == value) places.add(code.place(use.getInput(1), high).anyBase()); }
                    default -> { }
                }
            }
        }
        return places;
    }
}
