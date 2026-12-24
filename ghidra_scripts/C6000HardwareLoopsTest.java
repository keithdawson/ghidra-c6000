// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Execute the ordinary listing of tests/fixtures/hardware-loops.py. Usage: <cases.tsv>.

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;

public class C6000HardwareLoopsTest extends C6000ParallelInputsTest {
	private static final Map<String, List<String>> C = Map.of(
		"while-c", List.of("while( true )", " + 1;", ") break;"),
		"setup-c", List.of("do {", " = 0;", "param_2 + 2;", "while (param_2 != 0);"));

	/** The instructions that belong to a loop shown as an ordinary one. */
	private TreeMap<Address, Integer> marks() {
		var marks = new TreeMap<Address, Integer>();
		Register kind = currentProgram.getRegister("c_inert_wrap"), act = currentProgram.getRegister("c_loop_act");
		for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
			var value = instruction.getValue(kind, false);
			if (value == null || value.intValue() != 3) continue;
			marks.put(instruction.getAddress(), instruction.getValue(act, false).intValue());
		}
		return marks;
	}

	@Override
	protected void run() throws Exception {
		List<String> rows = Files.readAllLines(Path.of(getScriptArgs()[0]));
		// Two context fields on the same bits would both follow flow.
		for (Register field : currentProgram.getLanguage().getContextBaseRegister().getChildRegisters()) {
			if (field.followsFlow()) failures.add(field + " follows flow");
		}
		// Only loops in functions are converted, and nothing calls these.
		for (String row : rows) {
			Address start = toAddr(hex(row.split("\t")[1]));
			disassemble(start);
			if (getFunctionAt(start) == null) createFunction(start, null);
		}
		analyzeChanges(currentProgram);
		var marks = marks();
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			for (String row : rows) {
				String[] f = row.split("\t");
				Address start = toAddr(hex(f[1]));
				boolean shown = !marks.subMap(start, start.add(0x40)).isEmpty();
				if (shown == f[0].startsWith("unmoved-")) failures.add(f[0] + (shown ? " is" : " is not") + " a loop");
				if (Integer.parseInt(f[2]) != 0) check(f);
				List<String> expected = C.get(f[0]);
				if (expected == null) continue;
				String c = decompiler.decompileFunction(getFunctionAt(start), 30, monitor).getDecompiledFunction().getC();
				for (String part : expected) {
					if (!c.contains(part)) failures.add(f[0] + " lacks " + part + " in " + c);
				}
				if (c.contains("c6000_") || c.contains("WARNING")) failures.add(f[0] + " shows the buffer in " + c);
			}
		}
		finally {
			decompiler.dispose();
		}

		var manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		manager.reAnalyzeAll(null);
		manager.startAnalysis(monitor);
		if (!marks.equals(marks())) failures.add("a second analysis changed " + marks + " to " + marks());
		if (!failures.isEmpty()) throw new AssertionError(String.join("; ", failures));
		println("C6000_HARDWARE_LOOPS_OK cases=" + rows.size() + " marks=" + marks.size());
	}
}
