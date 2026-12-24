// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.util.*;
import c6000.C6000CoreCode.*;
import c6000.C6000CoreLinks.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds the code that reads or writes the buffer or message a call passes. Starts from the place that holds the buffer
 * pointer, follows copies of that pointer to other variables, and reports each memory access through any of them.
 *
 * Global variables are followed through the whole program; locals and structure fields only within their function,
 * because the same offset in another function may belong to another structure. A buffer passed to a function is
 * followed into it. If the call itself sits in a function that was given the buffer, that function's callers count too.
 */
final class C6000CoreBuffers {
    private static final int MAX_PLACES = 16, MAX_FUNCTIONS = 200, MAX_CALL_DEPTH = 3, MAX_WRAPPERS = 2;
    /** Calls that hand the buffer over, which are the links themselves, and those that only manage it or its queue. */
    private static final Set<String> HANDOFFS = Set.of("CHNL_issue", "CHNL_reclaim", "SIO_issue", "SIO_reclaim", "SIO_put", "SIO_get",
        "MSGQ_put", "MSGQ_get", "MSGQ_alloc", "MSGQ_free", "MSGQ_getSrcQueue", "MSGQ_close", "MSGQ_release",
        "Comm_put", "Comm_get", "Comm_alloc", "Comm_free", "Comm_getSrcQueue", "Comm_setSrcQueue");

    private final C6000CoreCode code;
    private final TaskMonitor monitor;
    private final Map<Address, List<Use>> found = new HashMap<>();

    C6000CoreBuffers(C6000CoreCode code, TaskMonitor monitor) { this.code = code;this.monitor = monitor; }

    /** Uses of this kind, and calls that pass the buffer to a function that cannot be followed. */
    List<Use> uses(Call call, Access access) throws CancelledException {
        var all = found.get(call.at());
        if (all == null) found.put(call.at(), all = find(call));
        return all.stream().filter(use -> use.access() == access || use.access() == Access.PASSES).toList();
    }

    private List<Use> find(Call call) throws CancelledException {
        var search = new Search();
        HighFunction high = code.decompile(call.caller(), monitor);
        if (high == null) return List.of();
        // The argument is the buffer itself for SIO_issue and the queue sends; for the others it points to where the buffer
        // pointer is kept. ChannelIOInfo starts with the buffer pointer (DSPLink chnldefs.h).
        boolean itself = Set.of("SIO_issue", "MSGQ_put", "Comm_put").contains(call.name());
        int index = switch (call.name()) {
            case "CHNL_reclaim" -> 3;
            case "CHNL_issue" -> 2;
            case "MSGQ_get" -> C6000CoreLinks.isArm(code.program) ? 2 : 1;
            default -> 1;
        };
        search.start(call.argument(index), itself, high, 0);
        search.run();
        return search.uses.stream().sorted(Comparator.comparing(Use::address)).toList();
    }

    private final class Search {
        private final Set<Place> places = new LinkedHashSet<>();
        private final Set<Varnode> values = new HashSet<>(); // buffer pointers that are in no known place
        private final Set<Function> functions = new LinkedHashSet<>();
        private final Set<Use> uses = new HashSet<>();
        private final Set<String> entered = new HashSet<>();

        void run() throws CancelledException {
            for (int before = -1; before != places.size();) {
                before = places.size();
                for (Place place : places)
                    if (place.kind() == Kind.GLOBAL) functions.addAll(readers(place.offset()));
                for (Function function : functions.stream().limit(MAX_FUNCTIONS).toList()) {
                    HighFunction high = code.libraryName(function.getEntryPoint()) != null ? null : code.decompile(function, monitor);
                    if (high != null) scan(high, values, 0);
                }
            }
        }

        /** Programs often wrap these calls, so when the argument is the caller's own parameter, start in its callers too. */
        void start(Varnode argument, boolean itself, HighFunction high, int depth) throws CancelledException {
            if (argument == null) return;
            functions.add(high.getFunction());
            if (itself) origins(argument, high); else hold(argument, high);
            Varnode given = C6000CoreCode.source(argument);
            if (depth >= MAX_WRAPPERS || !given.isInput() || !(given.getHigh() instanceof HighParam parameter)) return;
            Address wrapper = high.getFunction().getEntryPoint();
            for (Function caller : code.referrers(wrapper).stream().limit(MAX_FUNCTIONS).toList()) {
                HighFunction outer = code.decompile(caller, monitor);
                if (outer == null) continue;
                for (var ops = outer.getPcodeOps(); ops.hasNext();) {
                    PcodeOp op = ops.next();
                    if (op.getOpcode() == PcodeOp.CALL && op.getInput(0).getAddress().equals(wrapper))
                        start(C6000CoreCode.argument(op, parameter.getSlot()), itself, outer, depth + 1);
                }
            }
        }

        private void add(Place place) { if (place != null && places.size() < MAX_PLACES) places.add(place); }
        private void hold(Varnode pointer, HighFunction high) { if (pointer != null) add(code.place(pointer, high)); }

        /** Functions that use a global, directly or through an address constant kept beside ARM code. */
        private Set<Function> readers(long offset) throws CancelledException {
            var at = code.program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
            var found = new LinkedHashSet<>(code.referrers(at));
            found.addAll(code.dataPageUsers(offset, monitor));
            for (var reference : code.program.getReferenceManager().getReferencesTo(at))
                if (code.program.getListing().getDefinedDataContaining(reference.getFromAddress()) != null)
                    found.addAll(code.referrers(reference.getFromAddress()));
            return found;
        }

        /** The places a buffer pointer came from. */
        private void origins(Varnode value, HighFunction high) {
            var pending = new ArrayDeque<Varnode>();
            var seen = new HashSet<Varnode>();
            if (value != null) pending.add(value);
            while (!pending.isEmpty()) {
                Varnode next = pending.remove();
                if (next.isConstant() || !seen.add(next)) continue;
                Place own = C6000CoreCode.storage(next, high);
                if (own != null) { if (code.constant(next) == null) add(own); }
                PcodeOp from = next.getDef();
                if (from == null) { if (own == null && next.isRegister()) values.add(next); continue; }
                switch (from.getOpcode()) {
                    case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INDIRECT, PcodeOp.PTRSUB, PcodeOp.PTRADD, PcodeOp.INT_ADD ->
                        pending.add(from.getInput(0));
                    case PcodeOp.MULTIEQUAL -> pending.addAll(List.of(from.getInputs()));
                    case PcodeOp.LOAD -> add(code.place(from.getInput(1), high));
                    case PcodeOp.CALL -> values.add(next); // such as an allocation
                    default -> { }
                }
            }
        }

        /** Report accesses through the buffer pointer in one function, and note other places that receive a copy of it. */
        private boolean scan(HighFunction high, Set<Varnode> given, int depth) throws CancelledException {
            var reached = new HashSet<Varnode>();
            var pending = new ArrayDeque<Varnode>();
            var ops = new ArrayList<PcodeOp>();
            high.getPcodeOps().forEachRemaining(ops::add);
            for (PcodeOp op : ops) {
                Varnode out = op.getOutput();
                if (out != null && (given.contains(out) || held(out, high))) pending.add(out);
                for (Varnode in : op.getInputs()) if (given.contains(in) || held(in, high)) pending.add(in);
                if (op.getOpcode() == PcodeOp.LOAD && out.getSize() == 4 && places.contains(code.place(op.getInput(1), high))) pending.add(out);
                // Whatever is stored into a holder is also the buffer: follow it back to where it came from.
                if (op.getOpcode() == PcodeOp.STORE && places.contains(code.place(op.getInput(1), high))) origins(op.getInput(2), high);
                if (op.getOpcode() == PcodeOp.COPY && held(out, high)) origins(op.getInput(0), high);
            }
            boolean any = false;
            while (!pending.isEmpty()) {
                Varnode value = pending.remove();
                if (value.isConstant() || !reached.add(value)) continue;
                for (var uses = value.getDescendants(); uses != null && uses.hasNext();) {
                    PcodeOp use = uses.next();
                    Varnode out = use.getOutput();
                    switch (use.getOpcode()) {
                        case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.MULTIEQUAL, PcodeOp.INDIRECT, PcodeOp.PTRSUB, PcodeOp.INT_ADD, PcodeOp.INT_OR -> {
                            if (use.getOpcode() != PcodeOp.PTRSUB || use.getInput(0) == value) pending.add(out);
                            Place copy = C6000CoreCode.storage(out, high);
                            if (copy != null && depth == 0 && use.getOpcode() == PcodeOp.COPY) add(copy);
                        }
                        case PcodeOp.PTRADD -> { if (use.getInput(0) == value) pending.add(out); }
                        // Alignment and circular addressing masks keep the pointer; small masks take bits out of it.
                        case PcodeOp.INT_AND -> {
                            Long mask = code.constant(use.getInput(use.getInput(0) == value ? 1 : 0));
                            if (mask == null || mask > 0xffff) pending.add(out);
                        }
                        case PcodeOp.LOAD -> { any = true;report(high, use, Access.READS, "load"); }
                        case PcodeOp.STORE -> {
                            if (use.getInput(1) == value) { any = true;report(high, use, Access.WRITES, "store"); }
                            else if (depth == 0) add(code.place(use.getInput(1), high));
                        }
                        case PcodeOp.CALL, PcodeOp.CALLIND -> any |= passed(high, use, value, depth);
                        default -> { }
                    }
                }
            }
            return any;
        }

        private boolean held(Varnode value, HighFunction high) {
            Place own = value.getSize() == 4 ? C6000CoreCode.storage(value, high) : null;
            return own != null && places.contains(own);
        }

        private boolean passed(HighFunction high, PcodeOp call, Varnode value, int depth) throws CancelledException {
            boolean any = false;
            Address target = call.getOpcode() == PcodeOp.CALL ? call.getInput(0).getAddress() : null;
            String library = target == null ? null : code.libraryName(target);
            if (library != null && HANDOFFS.contains(library)) return false;
            for (int index = 0; C6000CoreCode.argument(call, index) != null; index++) {
                if (C6000CoreCode.argument(call, index) != value) continue;
                any = true;
                if (library != null) { report(high, call, index == 0 ? Access.WRITES : Access.READS, library);continue; }
                Function function = target == null ? null : code.program.getFunctionManager().getFunctionAt(target);
                if (function != null && follow(function, index, depth + 1)) continue;
                report(high, call, Access.PASSES, function == null ? "a function pointer" : function.getName());
            }
            return any;
        }

        /** False if nothing is known about what the function does with this parameter. */
        private boolean follow(Function function, int index, int depth) throws CancelledException {
            if (function.isThunk()) function = function.getThunkedFunction(true);
            if (function.isExternal() || depth > MAX_CALL_DEPTH) return false;
            if (!entered.add(function.getEntryPoint() + " " + index)) return true;
            HighFunction high = code.decompile(function, monitor);
            if (high == null || index >= high.getLocalSymbolMap().getNumParams()) return false;
            HighVariable parameter = high.getLocalSymbolMap().getParam(index);
            return parameter != null && scan(high, new HashSet<>(List.of(parameter.getInstances())), depth);
        }

        private void report(HighFunction high, PcodeOp op, Access access, String how) {
            Address at = op.getSeqnum().getTarget();
            uses.add(new Use(at, high.getFunction().getName(), access, how));
        }
    }
}
