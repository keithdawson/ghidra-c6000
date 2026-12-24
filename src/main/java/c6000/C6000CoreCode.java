// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.io.IOException;
import java.util.*;
import ghidra.app.decompiler.*;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.*;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/**
 * One program's decompiled functions, for a cross-core search. Calls to the library functions in {@link #LIBRARY}
 * always show all their arguments: without a prototype the decompiler often drops those after the first, and the
 * handoffs are in the later ones. The prototypes go to the decompiler only, never into the program.
 */
final class C6000CoreCode implements AutoCloseable {
    private static final DataType POINTER = new PointerDataType(VoidDataType.dataType, 4), INT = IntegerDataType.dataType;

    private record Prototype(DataType result, List<DataType> parameters) {}
    private static Prototype prototype(DataType result, DataType... parameters) { return new Prototype(result, List.of(parameters)); }

    /**
     * DSPLink chnl.h, proc.h and msgq.h, DSP/BIOS sio.h and msgq.h, Codec Engine Comm.h, C string.h. The two msgq.h files order the last
     * two parameters of MSGQ_get and MSGQ_alloc differently; all of them are one word, so one prototype fits both.
     */
    private static final Map<String, Prototype> LIBRARY = Map.ofEntries(
        Map.entry("PROC_start", prototype(INT, INT)),
        Map.entry("CHNL_issue", prototype(INT, INT, INT, POINTER)),
        Map.entry("CHNL_reclaim", prototype(INT, INT, INT, INT, POINTER)),
        Map.entry("SIO_create", prototype(POINTER, POINTER, INT, INT, POINTER)),
        Map.entry("SIO_issue", prototype(INT, POINTER, POINTER, INT, INT)),
        Map.entry("SIO_reclaim", prototype(INT, POINTER, POINTER, POINTER)),
        Map.entry("SIO_put", prototype(INT, POINTER, POINTER, INT)),
        Map.entry("SIO_get", prototype(INT, POINTER, POINTER)),
        Map.entry("MSGQ_open", prototype(INT, POINTER, POINTER, POINTER)),
        Map.entry("MSGQ_locate", prototype(INT, POINTER, POINTER, POINTER)),
        Map.entry("MSGQ_put", prototype(INT, INT, POINTER)),
        Map.entry("MSGQ_get", prototype(INT, INT, POINTER, POINTER)),
        Map.entry("MSGQ_alloc", prototype(INT, INT, POINTER, POINTER)),
        Map.entry("MSGQ_free", prototype(INT, POINTER)),
        Map.entry("MSGQ_close", prototype(INT, INT)),
        Map.entry("MSGQ_release", prototype(INT, INT)),
        Map.entry("MSGQ_getSrcQueue", prototype(INT, POINTER, POINTER)),
        Map.entry("Comm_create", prototype(POINTER, POINTER, POINTER, POINTER)),
        Map.entry("Comm_locate", prototype(INT, POINTER, POINTER)),
        Map.entry("Comm_put", prototype(INT, INT, POINTER)),
        Map.entry("Comm_get", prototype(INT, INT, POINTER, INT)),
        Map.entry("Comm_alloc", prototype(INT, INT, POINTER, INT)),
        Map.entry("Comm_free", prototype(INT, POINTER)),
        Map.entry("Comm_getSrcQueue", prototype(INT, POINTER, POINTER)),
        Map.entry("Comm_setSrcQueue", prototype(VoidDataType.dataType, POINTER, INT)),
        Map.entry("memcpy", prototype(POINTER, POINTER, POINTER, INT)),
        Map.entry("memmove", prototype(POINTER, POINTER, POINTER, INT)),
        Map.entry("memset", prototype(POINTER, POINTER, INT, INT)));

    private static final int DECOMPILE_SECONDS = 60, MAX_SUM_DEPTH = 6, MAX_WRAPPERS = 2, MAX_NAME = 64;

    /** A call to a library function. */
    record Call(String name, Address at, Function caller, PcodeOp op) {
        Varnode argument(int index) { return C6000CoreCode.argument(op, index); }
        C6000CoreLinks.Endpoint endpoint() { return new C6000CoreLinks.Endpoint(at, caller.getName(), name); }
    }

    final Program program;
    private final Map<Address, String> library = new HashMap<>();
    private final Map<Address, HighFunction> decompiled = new HashMap<>();
    /** Functions that did not decompile, so whatever they do is missing from the search. */
    final List<String> failures = new ArrayList<>();
    private final Set<Address> wrappers = new HashSet<>();
    private final ProgramDB prototypes;
    /** Where the data page register is, or null if this processor has none. */
    private final Address dataPage;
    /** The value of that register, which TI's linker records as $bss; null if it is not known. */
    private final Long dataPageStart;
    private Map<Long, Set<Function>> dataPageUsers;
    private final DecompInterface decompiler;
    private DecompInterface unjoined;

    C6000CoreCode(Program program, TaskMonitor monitor) throws CancelledException {
        this.program = program;
        dataPage = C6000PacketContext.isC6000(program) ? program.getRegister("B14").getAddress() : null;
        var start = dataPage == null ? null : program.getSymbolTable().getGlobalSymbols("$bss").stream().findFirst().orElse(null);
        dataPageStart = start == null ? null : start.getAddress().getOffset();
        for (Function function : program.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            Function real = function.isThunk() ? function.getThunkedFunction(true) : function;
            String name = LIBRARY.containsKey(real.getName()) ? real.getName() : cName(farCallTarget(real.getName()));
            if (LIBRARY.containsKey(name)) library.put(function.getEntryPoint(), name);
        }
        prototypes = prototypes();
        keepForwardingThunks();
        try { decompiler = open(true); }
        catch (IllegalStateException failed) { prototypes.release(this);throw failed; }
    }

    private DecompInterface open(boolean joinPredicates) {
        var opened = new TypedDecompiler();
        opened.toggleCCode(false);
        var options = new DecompileOptions();
        options.setPredicate(joinPredicates);
        opened.setOptions(options);
        if (opened.openProgram(program)) return opened;
        String message = opened.getLastMessage();
        opened.dispose();
        throw new IllegalStateException("Cannot decompile " + program.getName() + ": " + message);
    }

    @Override public void close() {
        decompiler.dispose();
        if (unjoined != null) unjoined.dispose();
        prototypes.release(this);
    }

    /** TI's COFF compiler puts an underscore before every C name. */
    static String cName(String name) { return name.startsWith("_") ? name.substring(1) : name; }

    /** TI's linker reaches a distant function through a stub named $Tramp$L$PI$$ and the function's name. */
    private static String farCallTarget(String name) {
        int prefix = name.startsWith("$Tramp$") ? name.indexOf("$$") : -1;
        return prefix < 0 ? name : name.substring(prefix + 2);
    }

    /** The name of the library function that starts here, or null. */
    String libraryName(Address address) { return library.get(address); }

    /** Null if the function does not decompile. */
    HighFunction decompile(Function function, TaskMonitor monitor) throws CancelledException {
        monitor.checkCancelled();
        Address entry = function.getEntryPoint();
        if (!decompiled.containsKey(entry)) {
            var high = decompiler.decompileFunction(function, DECOMPILE_SECONDS, monitor).getHighFunction();
            if (high == null) {
                // Joining branches on the same condition can fail on predicated DSP code ("Illegal op in iblock").
                if (unjoined == null) unjoined = open(false);
                high = unjoined.decompileFunction(function, DECOMPILE_SECONDS, monitor).getHighFunction();
            }
            monitor.checkCancelled();
            decompiled.put(entry, high);
            if (high == null) failures.add(function.getName() + " in " + program.getName());
        }
        return decompiled.get(entry);
    }

    /** Calls to these library functions, in address order. */
    List<Call> calls(Set<String> names, TaskMonitor monitor) throws CancelledException {
        var callers = new TreeMap<Address, Function>();
        for (var target : library.entrySet()) {
            if (!names.contains(target.getValue())) continue;
            for (Function caller : referrers(target.getKey()))
                if (!library.containsKey(caller.getEntryPoint())) callers.put(caller.getEntryPoint(), caller);
        }
        var found = new ArrayList<Call>();
        for (Function caller : callers.values()) {
            var high = decompile(caller, monitor);
            if (high == null) continue;
            for (var ops = high.getPcodeOps(); ops.hasNext();) {
                PcodeOp op = ops.next();
                String name = op.getOpcode() == PcodeOp.CALL ? library.get(op.getInput(0).getAddress()) : null;
                if (name == null || !names.contains(name)) continue;
                // The decompiler can run on into the next function, which is then searched on its own.
                Function owner = program.getFunctionManager().getFunctionContaining(op.getSeqnum().getTarget());
                if (owner == null || owner.equals(caller)) found.add(new Call(name, op.getSeqnum().getTarget(), caller, op));
            }
        }
        found.sort(Comparator.comparing(Call::at));
        return found;
    }

    /**
     * Functions that use this address as an offset from the data page register. The program has no references for
     * these, because analysis does not know the register's value.
     */
    Set<Function> dataPageUsers(long address, TaskMonitor monitor) throws CancelledException {
        if (dataPageStart == null) return Set.of();
        if (dataPageUsers == null) {
            var users = new HashMap<Long, Set<Function>>();
            for (Instruction instruction : program.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                Function function = null;
                for (PcodeOp op : instruction.getPcode()) {
                    if (op.getOpcode() != PcodeOp.INT_ADD || !op.getInput(0).getAddress().equals(dataPage) || !op.getInput(1).isConstant()) continue;
                    if (function == null) function = program.getFunctionManager().getFunctionContaining(instruction.getAddress());
                    long at = dataPageStart + (int) op.getInput(1).getOffset() & 0xffffffffL;
                    if (function != null) users.computeIfAbsent(at, k -> new LinkedHashSet<>()).add(function);
                }
            }
            dataPageUsers = users;
        }
        return dataPageUsers.getOrDefault(address, Set.of());
    }

    /** Functions with a reference to this address. */
    List<Function> referrers(Address address) {
        var found = new ArrayList<Function>();
        for (Reference reference : program.getReferenceManager().getReferencesTo(address)) {
            Function function = program.getFunctionManager().getFunctionContaining(reference.getFromAddress());
            if (function != null && !found.contains(function)) found.add(function);
        }
        return found;
    }

    // ---- Prototypes ----

    /** An empty program that only holds the library functions, at their addresses in the real one. */
    private ProgramDB prototypes() {
        ProgramDB holder;
        try {
            var language = program.getLanguage();
            holder = new ProgramDB("prototypes", language, language.getCompilerSpecByID(program.getCompilerSpec().getCompilerSpecID()), this);
        } catch (IOException failed) { throw new IllegalStateException(failed); }
        int transaction = holder.startTransaction("Library prototypes");
        try {
            for (var entry : library.entrySet()) {
                Address at = entry.getKey();
                Prototype prototype = LIBRARY.get(entry.getValue());
                Function function = holder.getFunctionManager().createFunction(entry.getValue(), at, new AddressSet(at), SourceType.IMPORTED);
                var parameters = new ArrayList<Variable>();
                for (DataType type : prototype.parameters) parameters.add(new ParameterImpl(null, type, holder));
                function.updateFunction(CompilerSpec.CALLING_CONVENTION_default, new ReturnParameterImpl(prototype.result, holder),
                    parameters, FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.IMPORTED);
            }
        } catch (InvalidInputException | DuplicateNameException | OverlappingFunctionException failed) {
            holder.release(this);
            throw new IllegalStateException(failed);
        } finally { if (!holder.isClosed()) holder.endTransaction(transaction, true); }
        return holder;
    }

    /**
     * Ghidra also marks a small function that ends in a jump as a thunk, although it may set arguments first. Such a
     * function is a caller of the library function, not another name for it.
     */
    private void keepForwardingThunks() {
        int transaction = prototypes.startTransaction("Remove wrappers");
        try {
            for (Address entry : List.copyOf(library.keySet())) {
                Function function = program.getFunctionManager().getFunctionAt(entry), prototype = prototypes.getFunctionManager().getFunctionAt(entry);
                if (!function.isThunk() || !setsArgument(function, prototype)) continue;
                wrappers.add(entry);
                library.remove(entry);
                prototypes.getFunctionManager().removeFunction(entry);
            }
        } finally { prototypes.endTransaction(transaction, true); }
    }

    private boolean setsArgument(Function thunk, Function prototype) {
        for (Instruction instruction : program.getListing().getInstructions(thunk.getBody(), true))
            for (PcodeOp op : instruction.getPcode()) {
                Varnode out = op.getOutput();
                if (out == null || !out.isRegister()) continue;
                for (Parameter parameter : prototype.getParameters())
                    for (Varnode storage : parameter.getVariableStorage().getVarnodes()) if (storage.intersects(out)) return true;
            }
        return false;
    }

    /** The function whose code this one runs: itself, unless it only forwards. */
    Function forwarded(Function function) {
        return function.isThunk() && !wrappers.contains(function.getEntryPoint()) ? function.getThunkedFunction(true) : function;
    }

    private final class TypedDecompiler extends DecompInterface {
        @Override protected void initializeProcess() throws IOException, DecompileException {
            // openProgram has just made the standard callback; the decompiler process registers whichever is set here.
            if (!(decompCallback instanceof TypedCallback)) decompCallback = new TypedCallback();
            super.initializeProcess();
        }
    }

    /** Answers the decompiler's question "what is at this address?" for library functions; the program answers the rest. */
    private final class TypedCallback extends DecompileCallback {
        private final PcodeDataTypeManager types;
        TypedCallback() { this(new PcodeDataTypeManager(program, new IdentityNameTransformer())); }
        private TypedCallback(PcodeDataTypeManager types) {
            super(program, program.getLanguage(), program.getCompilerSpec(), types);
            this.types = types;
        }
        /** Compilers end a function with a jump to the function it calls last; shown as a call, it has its arguments. */
        @Override public void getPcode(Address address, PatchEncoder encoder) {
            Instruction jump = program.getListing().getInstructionAt(address);
            if (jump == null || !jump.getFlowType().isUnConditional() || !jump.getFlowType().isJump() || jump.getFlowOverride() != FlowOverride.NONE ||
                    jump.getFlows().length != 1 || !library.containsKey(jump.getFlows()[0])) {
                super.getPcode(address, encoder);
                return;
            }
            try {
                jump.getPrototype().getPcodePacked(encoder, jump.getInstructionContext(), new InstructionPcodeOverride(jump) {
                    @Override public FlowOverride getFlowOverride() { return FlowOverride.CALL_RETURN; }
                });
            } catch (IOException failed) {
                encoder.clear();
                super.getPcode(address, encoder);
            }
        }
        @Override public void getMappedSymbols(Address address, Encoder encoder) throws IOException {
            Function known = address.isMemoryAddress() ? prototypes.getFunctionManager().getFunctionAt(address) : null;
            if (known == null) { super.getMappedSymbols(address, encoder); return; }
            // The decompiler tells symbols apart by ID, so this must be the function's ID in the real program.
            long id = program.getFunctionManager().getFunctionAt(address).getSymbol().getID();
            var high = new HighFunction(known, program.getLanguage(), program.getCompilerSpec(), types) {
                @Override public long getID() { return id; }
            };
            high.grabFromFunction(PrototypeModel.UNKNOWN_EXTRAPOP, false, false);
            encoder.openElement(ElementId.ELEM_DOC);
            encoder.writeUnsignedInteger(AttributeId.ATTRIB_ID, Namespace.GLOBAL_NAMESPACE_ID);
            HighSymbol.encodeMapSym(encoder, new HighFunctionSymbol(address, 1, high));
            encoder.closeElement(ElementId.ELEM_DOC);
        }
    }

    // ---- Following values through the decompiler's data flow ----

    /** Null when the decompiler did not recover this argument. */
    static Varnode argument(PcodeOp call, int index) { return index + 1 < call.getNumInputs() ? call.getInput(index + 1) : null; }

    static Varnode source(Varnode value) {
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

    /**
     * The value, if it is fixed: a constant, a word read from memory that does not change, or a sum of those. ARM code
     * keeps its addresses in such words, and position-independent code adds the program counter to them.
     */
    Long constant(Varnode value) { return constant(value, 0); }

    private Long constant(Varnode value, int depth) {
        value = source(value);
        if (value == null || depth > MAX_SUM_DEPTH) return null;
        if (value.isConstant()) return value.getOffset();
        if (isMemory(value)) return fixedWord(value.getAddress(), value.getSize());
        PcodeOp from = value.getDef();
        if (from == null || value.getSize() != 4) return null;
        switch (from.getOpcode()) {
            case PcodeOp.INT_ADD, PcodeOp.PTRSUB -> {
                Long base = constant(from.getInput(0), depth + 1);
                Long offset = base == null ? null : constant(from.getInput(1), depth + 1);
                return offset == null ? null : base + offset & 0xffffffffL;
            }
            case PcodeOp.LOAD -> {
                Long at = constant(from.getInput(1), depth + 1);
                return at == null ? null : fixedWord(address(at), 4);
            }
            default -> { return null; }
        }
    }

    /** A word in read-only memory, or in an ELF global offset table, which only the loader writes. */
    private Long fixedWord(Address at, int size) {
        MemoryBlock block = program.getMemory().getBlock(at);
        if (size != 4 || block == null || !block.isInitialized() || block.isVolatile()) return null;
        if (block.isWrite() && !block.getName().equals(".got")) return null;
        try { return Integer.toUnsignedLong(program.getMemory().getInt(at)); }
        catch (MemoryAccessException unreadable) { return null; }
    }

    private Address address(long offset) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset & 0xffffffffL);
    }

    static boolean isMemory(Varnode value) {
        return value.getAddress().isMemoryAddress() && !value.isConstant() && !value.isUnique() && !value.isRegister();
    }

    /** The C string this argument points to, or null if the pointer is not fixed or no printable string is there. */
    String text(Varnode pointer) {
        Long at = constant(pointer);
        if (at == null) return null;
        var text = new StringBuilder();
        try {
            for (int i = 0; i < MAX_NAME; i++) {
                char c = (char) (program.getMemory().getByte(address(at).add(i)) & 0xff);
                if (c == 0) return text.isEmpty() ? null : text.toString();
                if (c < 0x20 || c > 0x7e) return null;
                text.append(c);
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException notText) { return null; }
        return null;
    }

    enum Kind { GLOBAL, DATA_PAGE, STACK, FIELD }

    /**
     * A memory location: a fixed address, an offset from the C6000 data page register where its value is unknown (also
     * a global variable, since that register is the same in the whole program), a local variable of one function, or an offset from an unknown pointer.
     * The base is that pointer; without it, every structure with a field at this offset counts as the same place.
     */
    record Place(Kind kind, long offset, Address function, Varnode base) {
        static Place global(long address) { return new Place(Kind.GLOBAL, address & 0xffffffffL, null, null); }
        static Place local(long offset, HighFunction high) {
            return new Place(Kind.STACK, (int) offset, high.getFunction().getEntryPoint(), null);
        }
        Place anyBase() { return kind == Kind.FIELD ? new Place(kind, offset, null, null) : this; }
    }

    /**
     * These values where they come from: when one is a parameter, the arguments each caller passes, together. Programs
     * often wrap library calls, and the wrapper itself does not say which queue or channel it is for.
     */
    List<List<Varnode>> given(List<Varnode> values, TaskMonitor monitor) throws CancelledException { return given(values, 0, monitor); }

    private List<List<Varnode>> given(List<Varnode> values, int depth, TaskMonitor monitor) throws CancelledException {
        var parameters = new HashMap<Integer, Integer>();
        HighFunction high = null;
        for (int i = 0; i < values.size(); i++) {
            Varnode value = source(values.get(i));
            if (value == null || !value.isInput() || !(value.getHigh() instanceof HighParam parameter)) continue;
            parameters.put(i, parameter.getSlot());
            high = parameter.getHighFunction();
        }
        if (high == null) return List.of(values);
        var found = new ArrayList<List<Varnode>>();
        if (depth >= MAX_WRAPPERS) return found;
        Address wrapper = high.getFunction().getEntryPoint();
        for (Function caller : referrers(wrapper)) {
            HighFunction outer = decompile(caller, monitor);
            if (outer == null) continue;
            for (var ops = outer.getPcodeOps(); ops.hasNext();) {
                PcodeOp op = ops.next();
                if (op.getOpcode() != PcodeOp.CALL || !op.getInput(0).getAddress().equals(wrapper)) continue;
                var passed = new ArrayList<>(values);
                for (var parameter : parameters.entrySet()) passed.set(parameter.getKey(), argument(op, parameter.getValue()));
                if (!passed.contains(null)) found.addAll(given(passed, depth + 1, monitor));
            }
        }
        return found;
    }

    /** The place this pointer points to. */
    Place place(Varnode pointer, HighFunction high) {
        long offset = 0;
        for (int step = 0; step < 32; step++) {
            Long fixed = constant(pointer);
            if (fixed != null) return Place.global(fixed + offset);
            pointer = source(pointer);
            PcodeOp from = pointer == null ? null : pointer.getDef();
            if (from == null) break;
            if (from.getOpcode() == PcodeOp.INDIRECT) { pointer = from.getInput(0);continue; } // a call that may have changed it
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
        if (pointer != null && pointer.isInput() && pointer.isRegister() && pointer.getAddress().equals(dataPage))
            return dataPageStart == null ? new Place(Kind.DATA_PAGE, (int) offset, null, null) : Place.global(dataPageStart + offset);
        var stack = program.getCompilerSpec().getStackPointer();
        boolean local = pointer != null && pointer.isRegister() && stack != null && pointer.getAddress().equals(stack.getAddress());
        return local ? Place.local(offset, high) : new Place(Kind.FIELD, (int) offset, high.getFunction().getEntryPoint(), pointer);
    }

    /** The place this varnode itself occupies, if that is memory. */
    static Place storage(Varnode value, HighFunction high) {
        if (value.getAddress().isStackAddress()) return Place.local(value.getOffset(), high);
        return isMemory(value) ? Place.global(value.getOffset()) : null;
    }
}
