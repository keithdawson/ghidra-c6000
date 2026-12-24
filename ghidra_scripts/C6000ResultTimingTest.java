// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Execute the ordinary listing of tests/fixtures/result-timing.py. Usage: <cases.tsv>.

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class C6000ResultTimingTest extends C6000ParallelInputsTest {
	/** The loaded word less the pointer it was loaded through, which the load replaced. */
	private static final Map<String, String> C = Map.of(
		"early-read", "return *(int *)(param_1 & 0xfffffffc) - (param_1 + 4);",
		"branch-window", "return *(int *)(param_1 & 0xfffffffc) - param_1;");

	/** Where a result is held or landed. */
	private TreeMap<Address, String> marks() {
		var marks = new TreeMap<Address, String>();
		for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
			String mark = field(instruction, "c_out_hold") + "/" + field(instruction, "c_out_land");
			if (!mark.equals("0/0")) marks.put(instruction.getAddress(), mark);
		}
		return marks;
	}

	private int field(Instruction instruction, String name) {
		Register register = currentProgram.getRegister(name);
		var value = instruction.getValue(register, false);
		return value == null ? 0 : value.intValue();
	}

	@Override
	protected void run() throws Exception {
		List<String> rows = Files.readAllLines(Path.of(getScriptArgs()[0]));
		// Only function bodies are timed, and nothing calls these.
		for (String row : rows) {
			Address start = toAddr(hex(row.split("\t")[1]));
			disassemble(start);
			if (getFunctionAt(start) == null) createFunction(start, null);
		}
		analyzeChanges(currentProgram);
		var marks = marks();
		for (String row : rows) {
			String[] f = row.split("\t");
			check(f);
			Address start = toAddr(hex(f[1]));
			boolean held = !marks.subMap(start, start.add(0x40)).isEmpty();
			if (held == f[0].startsWith("unmoved-")) failures.add(f[0] + (held ? " is" : " is not") + " delayed");
		}

		var manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		manager.reAnalyzeAll(null);
		manager.startAnalysis(monitor);
		if (!marks.equals(marks())) failures.add("a second analysis changed " + marks + " to " + marks());

		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			for (String row : rows) {
				String expected = C.get(row.split("\t")[0]);
				if (expected == null) continue;
				Function function = getFunctionAt(toAddr(hex(row.split("\t")[1])));
				String c = decompiler.decompileFunction(function, 30, monitor).getDecompiledFunction().getC();
				if (!c.contains(expected)) failures.add(row.split("\t")[0] + " decompiled as " + c);
				if (c.contains("NEXT")) failures.add("internal register in " + c);
			}
		}
		finally {
			decompiler.dispose();
		}
		if (!failures.isEmpty()) throw new AssertionError(String.join("; ", failures));
		println("C6000_RESULT_TIMING_OK cases=" + rows.size() + " marks=" + marks.size());
	}
}
