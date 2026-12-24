// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Decompile the functions of tests/fixtures/linear-addressing.py. Usage: <cases.tsv>.

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;

public class C6000LinearAddressingTest extends GhidraScript {
	@Override
	protected void run() throws Exception {
		var failures = new ArrayList<String>();
		List<String> rows = Files.readAllLines(Path.of(getScriptArgs()[0]));
		Register amr = currentProgram.getRegister("AMR");
		var context = currentProgram.getProgramContext();
		for (String row : rows) {
			Address start = toAddr(Long.parseLong(row.split("\t")[1], 16));
			// The analyzer must keep a value the user chose: A4 circular, two-byte block.
			if (row.startsWith("user-value")) context.setValue(amr, start, start, BigInteger.ONE);
			disassemble(start);
			if (getFunctionAt(start) == null) createFunction(start, null);
		}
		analyzeChanges(currentProgram);
		var manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		manager.reAnalyzeAll(null);
		manager.startAnalysis(monitor);

		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			for (String row : rows) {
				String name = row.split("\t")[0];
				Address start = toAddr(Long.parseLong(row.split("\t")[1], 16));
				BigInteger value = context.getValue(amr, start, false);
				BigInteger expected = name.equals("reads-amr") ? null :
					name.equals("user-value") ? BigInteger.ONE : BigInteger.ZERO;
				if (!java.util.Objects.equals(value, expected)) failures.add(name + " assumes AMR=" + value);
				String c = decompiler.decompileFunction(getFunctionAt(start), 30, monitor).getDecompiledFunction().getC();
				boolean linear = c.contains("return param_1 + 4;");
				boolean circular = c.contains("_AMR");
				boolean right = switch (name) {
					case "reads-amr" -> circular && !linear;
					case "user-value" -> !circular && !linear;
					default -> linear && !circular && !c.contains("WARNING");
				};
				if (!right) failures.add(name + " decompiled as " + c);
			}
		}
		finally {
			decompiler.dispose();
		}
		if (!failures.isEmpty()) throw new AssertionError(String.join("; ", failures));
		println("C6000_LINEAR_ADDRESSING_OK cases=" + rows.size());
	}
}
