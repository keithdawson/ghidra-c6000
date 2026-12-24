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

    /** DSPLink chnl.h and proc.h, DSP/BIOS sio.h, C string.h. */
    private static final Map<String, Prototype> LIBRARY = Map.ofEntries(
        Map.entry("PROC_start", prototype(INT, INT)),
        Map.entry("CHNL_issue", prototype(INT, INT, INT, POINTER)),
        Map.entry("CHNL_reclaim", prototype(INT, INT, INT, INT, POINTER)),
        Map.entry("SIO_create", prototype(POINTER, POINTER, INT, INT, POINTER)),
        Map.entry("SIO_issue", prototype(INT, POINTER, POINTER, INT, INT)),
        Map.entry("SIO_reclaim", prototype(INT, POINTER, POINTER, POINTER)),
        Map.entry("SIO_put", prototype(INT, POINTER, POINTER, INT)),
        Map.entry("SIO_get", prototype(INT, POINTER, POINTER)),
        Map.entry("memcpy", prototype(POINTER, POINTER, POINTER, INT)),
        Map.entry("memmove", prototype(POINTER, POINTER, POINTER, INT)),
        Map.entry("memset", prototype(POINTER, POINTER, INT, INT)));

    private static final int DECOMPILE_SECONDS = 60;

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
    private final ProgramDB prototypes;
    private final DecompInterface decompiler;

    C6000CoreCode(Program program, TaskMonitor monitor) throws CancelledException {
        this.program = program;
        for (Function function : program.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            Function real = function.isThunk() ? function.getThunkedFunction(true) : function;
            String name = LIBRARY.containsKey(real.getName()) ? real.getName() : cName(real.getName());
            if (LIBRARY.containsKey(name)) library.put(function.getEntryPoint(), name);
        }
        prototypes = prototypes();
        decompiler = new TypedDecompiler();
        decompiler.toggleCCode(false);
        if (!decompiler.openProgram(program)) {
            String message = decompiler.getLastMessage();
            close();
            throw new IllegalStateException("Cannot decompile " + program.getName() + ": " + message);
        }
    }

    @Override public void close() {
        decompiler.dispose();
        prototypes.release(this);
    }

    /** TI's COFF compiler puts an underscore before every C name. */
    static String cName(String name) { return name.startsWith("_") ? name.substring(1) : name; }

    /** The name of the library function that starts here, or null. */
    String libraryName(Address address) { return library.get(address); }

    /** Null if the function does not decompile. */
    HighFunction decompile(Function function, TaskMonitor monitor) throws CancelledException {
        monitor.checkCancelled();
        Address entry = function.getEntryPoint();
        if (!decompiled.containsKey(entry)) {
            var result = decompiler.decompileFunction(function, DECOMPILE_SECONDS, monitor);
            monitor.checkCancelled();
            decompiled.put(entry, result.getHighFunction());
            if (result.getHighFunction() == null) failures.add(function.getName() + " in " + program.getName());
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
                if (name != null && names.contains(name)) found.add(new Call(name, op.getSeqnum().getTarget(), caller, op));
            }
        }
        found.sort(Comparator.comparing(Call::at));
        return found;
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

    /** The value, if it is a constant or was read from a constant in read-only memory, as ARM code does for addresses. */
    Long constant(Varnode value) {
        value = source(value);
        if (value == null) return null;
        if (value.isConstant()) return value.getOffset();
        return isMemory(value) ? readOnlyWord(value) : null;
    }

    private Long readOnlyWord(Varnode value) {
        MemoryBlock block = program.getMemory().getBlock(value.getAddress());
        if (value.getSize() != 4 || block == null || !block.isInitialized() || block.isWrite() || block.isVolatile()) return null;
        try { return Integer.toUnsignedLong(program.getMemory().getInt(value.getAddress())); }
        catch (MemoryAccessException unreadable) { return null; }
    }

    static boolean isMemory(Varnode value) {
        return value.getAddress().isMemoryAddress() && !value.isConstant() && !value.isUnique() && !value.isRegister();
    }

    /** A constant pointer, which the decompiler writes as a constant or as PTRSUB(0, offset). */
    Long pointer(Varnode value) {
        Long fixed = constant(value);
        if (fixed != null) return fixed;
        value = source(value);
        PcodeOp from = value == null ? null : value.getDef();
        if (from == null || from.getOpcode() != PcodeOp.PTRSUB) return null;
        Long base = constant(from.getInput(0)), offset = constant(from.getInput(1));
        return base == null || offset == null ? null : base + offset;
    }

    enum Kind { GLOBAL, STACK, FIELD }

    /**
     * A memory location: a fixed address, a local variable of one function, or an offset from an unknown pointer.
     * The base is that pointer; without it, every structure with a field at this offset counts as the same place.
     */
    record Place(Kind kind, long offset, Address function, Varnode base) {
        static Place global(long address) { return new Place(Kind.GLOBAL, address & 0xffffffffL, null, null); }
        static Place local(long offset, HighFunction high) {
            return new Place(Kind.STACK, (int) offset, high.getFunction().getEntryPoint(), null);
        }
        Place anyBase() { return kind == Kind.FIELD ? new Place(kind, offset, null, null) : this; }
    }

    /** The place this pointer points to. */
    Place place(Varnode pointer, HighFunction high) {
        long offset = 0;
        for (int step = 0; step < 32; step++) {
            Long fixed = pointer(pointer);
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
