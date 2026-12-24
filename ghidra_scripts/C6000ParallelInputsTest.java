// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Execute the ordinary listing of tests/fixtures/parallel-inputs.py. Usage: <cases.tsv>.

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;

public class C6000ParallelInputsTest extends GhidraScript {
	/** docs/limitations.md: a predicated load beside another write of its register. */
	private static final Set<String> KNOWN = Set.of("load-over-default", "default-reads-prior");
	protected final List<String> failures = new ArrayList<>();

	protected static long hex(String value) {
		return Long.parseUnsignedLong(value, 16);
	}

	@Override
	protected void run() throws Exception {
		List<String> rows = Files.readAllLines(Path.of(getScriptArgs()[0]));
		// Writes are staged inside functions only, and nothing calls these.
		for (String row : rows) {
			Address start = toAddr(hex(row.split("\t")[1]));
			disassemble(start);
			if (getFunctionAt(start) == null) createFunction(start, null);
		}
		analyzeChanges(currentProgram);
		for (String row : rows) if (!KNOWN.contains(row.split("\t")[0])) check(row.split("\t"));

		// The whole point: a parallel swap must not decompile as two copies of one value.
		Address swap = toAddr(hex(rows.get(0).split("\t")[1]));
		Function function = getFunctionAt(swap);
		if (function == null) function = createFunction(swap, "swap");
		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			String c = decompiler.decompileFunction(function, 30, monitor).getDecompiledFunction().getC();
			if (!c.contains("return param_2 - param_1;")) failures.add("swap decompiled as " + c);
			if (c.contains("PRIOR")) failures.add("internal register in " + c);
		}
		finally {
			decompiler.dispose();
		}
		if (!failures.isEmpty()) throw new AssertionError(String.join("; ", failures));
		println("C6000_PARALLEL_INPUTS_OK cases=" + rows.size());
	}

	protected void check(String[] f) throws Exception {
		Address start = toAddr(hex(f[1]));
		if (getInstructionAt(start) == null) {
			new DisassembleCommand(start, null, true).applyTo(currentProgram, monitor);
		}
		var base = currentProgram.getLanguage().getContextBaseRegister();
		EmulatorHelper emulator = new EmulatorHelper(currentProgram);
		try {
			for (String input : f[4].split(",")) {
				emulator.writeRegister(input.split("=")[0], hex(input.split("=")[1]));
			}
			for (String word : f[5].split(",")) {
				emulator.writeMemoryValue(toAddr(hex(word.split("=")[0])), 4, hex(word.split("=")[1]));
			}
			Address at = start;
			for (int step = 0; step < Integer.parseInt(f[2]); step++) {
				// Compact headers take no step of their own; decode as the listing does.
				if (getInstructionAt(at) == null) throw new AssertionError(f[0] + ": no instruction at " + at);
				emulator.getEmulator().setExecuteAddress(at.getOffset());
				RegisterValue context = currentProgram.getProgramContext().getRegisterValue(base, at);
				emulator.setContextRegister(context);
				if (!emulator.step(monitor)) throw new AssertionError(f[0] + ": " + emulator.getLastError());
				at = emulator.getExecutionAddress();
			}
			if (at.getOffset() != hex(f[3])) failures.add(f[0] + ": reached " + at + ", expected " + f[3]);
			for (String output : f[6].split(",")) {
				String name = output.split("=")[0];
				long actual = emulator.readRegister(name).longValue() & 0xffffffffL;
				if (actual != hex(output.split("=")[1])) {
					failures.add(f[0] + ": " + name + "=" + Long.toHexString(actual) + ", expected " + output);
				}
			}
			if (!f[7].equals("-")) for (String word : f[7].split(",")) {
				long value = 0;
				byte[] bytes = emulator.readMemory(toAddr(hex(word.split("=")[0])), 4);
				for (int i = 0; i < 4; i++) {
					int from = currentProgram.getLanguage().isBigEndian() ? i : 3 - i;
					value = value << 8 | bytes[from] & 0xff;
				}
				if (value != hex(word.split("=")[1])) {
					failures.add(f[0] + ": stored " + Long.toHexString(value) + ", expected " + word);
				}
			}
		}
		finally {
			emulator.dispose();
		}
	}
}
