// SPDX-License-Identifier: Apache-2.0
package c6000;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Shows a load or multiply result only after the code that still uses the old value (C6000ResultTiming). */
public class C6000ResultTimingAnalyzer extends AbstractAnalyzer {
    public C6000ResultTimingAnalyzer() {
        super("C6000 Result Timing",
            "Delays load and multiply results past the instructions that still use the register's old value",
            AnalyzerType.FUNCTION_ANALYZER);
        setDefaultEnablement(true);
        // After the delay windows are final.
        setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after().after().after());
    }

    @Override
    public boolean canAnalyze(Program program) {
        return C6000PacketContext.isC6000(program);
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
            MessageLog log) throws CancelledException {
        var bodies = new AddressSet();
        for (var function : program.getFunctionManager().getFunctions(set, true)) {
            monitor.checkCancelled();
            // A reviewed schedule models every latency and is bound to this decoding.
            if (!C6000PipelineContracts.isRecorded(program, function)) bodies.add(function.getBody());
        }
        try {
            int delayed = C6000ResultTiming.apply(program, bodies, monitor);
            if (delayed > 0) Msg.info(this, "C6000 Result Timing> delayed " + delayed + " result(s)");
        }
        catch (CancelledException e) {
            throw e;
        }
        catch (Exception e) {
            throw new IllegalStateException("C6000 result timing failed", e);
        }
        return true;
    }
}
