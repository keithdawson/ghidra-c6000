// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.math.BigInteger;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Assumes linear addressing where a function starts, as the calling convention does.
 *
 * <p>Compiled code relies on AMR holding its default, linear addressing, and code that calls
 * it must restore that first (SPRUI04 8.4 and 8.6). Without the assumption every access
 * through A4-A7 or B4-B7 shows the circular-addressing arithmetic. Functions that access AMR
 * themselves, such as interrupt handlers that save it, are left alone.
 */
public class C6000LinearAddressingAnalyzer extends AbstractAnalyzer {
    public C6000LinearAddressingAnalyzer() {
        super("C6000 Linear Addressing",
            "Assumes AMR is 0 at the start of functions that do not access it, as TI's calling convention requires",
            AnalyzerType.FUNCTION_ANALYZER);
        setDefaultEnablement(true);
        // After the function bodies are final and before references are derived from constants.
        setPriority(AnalysisPriority.REFERENCE_ANALYSIS.before().before());
    }

    @Override
    public boolean canAnalyze(Program program) {
        return C6000PacketContext.isC6000(program);
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
            MessageLog log) throws CancelledException {
        Register amr = program.getRegister("AMR");
        int assumed = 0;
        for (Function function : program.getFunctionManager().getFunctions(set, true)) {
            monitor.checkCancelled();
            Address entry = function.getEntryPoint();
            // A value the user set wins; a reviewed schedule states its own entry conditions.
            if (function.isExternal() || program.getProgramContext().getValue(amr, entry, false) != null ||
                C6000PipelineContracts.isRecorded(program, function) || accesses(program, function, amr)) continue;
            try {
                program.getProgramContext().setValue(amr, entry, entry, BigInteger.ZERO);
                assumed++;
            }
            catch (ContextChangeException e) {
                throw new IllegalStateException("AMR is not a decode context register", e);
            }
        }
        if (assumed > 0) Msg.info(this, "C6000 Linear Addressing> assumed AMR=0 at " + assumed + " function(s)");
        return true;
    }

    /** Whether an MVC of the function names AMR; addressing uses it without naming it. */
    private static boolean accesses(Program program, Function function, Register amr) {
        for (Instruction instruction : program.getListing().getInstructions(function.getBody(), true)) {
            for (int i = 0; i < instruction.getNumOperands(); i++) {
                if (amr.equals(instruction.getRegister(i))) return true;
            }
        }
        return false;
    }
}
