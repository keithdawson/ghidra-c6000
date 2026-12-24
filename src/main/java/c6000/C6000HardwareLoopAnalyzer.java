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

/** Shows loop-buffer loops as ordinary loops where both compute the same (C6000HardwareLoops). */
public class C6000HardwareLoopAnalyzer extends AbstractAnalyzer {
    public C6000HardwareLoopAnalyzer() {
        super("C6000 Hardware Loops",
            "Shows software-pipelined SPLOOP loops as ordinary loops where that is proved to compute the same registers",
            AnalyzerType.FUNCTION_ANALYZER);
        setDefaultEnablement(true);
        // After packet staging, whose held writes the proof reads.
        setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after().after().after().after().after());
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
            // A reviewed schedule runs the loop buffer itself and is bound to this decoding.
            if (!C6000PipelineContracts.isRecorded(program, function)) bodies.add(function.getBody());
        }
        try {
            int shown = C6000HardwareLoops.apply(program, bodies, monitor);
            if (shown > 0) Msg.info(this, "C6000 Hardware Loops> " + shown + " loop(s) shown as ordinary loops");
        }
        catch (CancelledException e) {
            throw e;
        }
        catch (Exception e) {
            throw new IllegalStateException("C6000 hardware loops failed", e);
        }
        return true;
    }
}
