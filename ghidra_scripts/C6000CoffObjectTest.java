// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check an auto-analysed tests/fixtures/coff-object.py TI COFF object imported without a language.

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.Symbol;

public class C6000CoffObjectTest extends GhidraScript {
	private final List<String> failures = new ArrayList<>();

	@Override
	protected void run() throws Exception {
		long text = at("_start");
		long text2 = at("_far");
		long var = at("_var");
		long bss = var - 8;
		long ext = at("_ext");
		long cinit = getMemoryBlock(".cinit").getStart().getOffset();
		// Moved sections, or the checks below prove nothing.
		if (text == 0 || text2 == text || bss == 0 || ext == 0) throw new AssertionError("not placed");

		field("B _ext", text, 7, 21, ext - text >> 2);
		field("MVK _var", text + 0x04, 7, 16, var);
		field("MVKH _var", text + 0x08, 7, 16, var >> 16);
		field("LDW *+B14(_var)", text + 0x0c, 8, 15, 8 / 4);
		field("LDB *+B14(_bytes)", text + 0x10, 8, 15, 0x12);
		field("MVK _ext expression", text + 0x14, 7, 16, ext);
		field("MVKH _ext expression", text + 0x18, 7, 16, ext >> 16);
		field("MVK signed _var", text + 0x1c, 7, 16, var);
		field("B _ext, second packet", text + 0x20, 7, 21, ext - (text + 0x20) >> 2);
		field("MVK $bss", text + 0x24, 7, 16, bss);
		field("BDEC _far", text + 0x28, 13, 10, text2 - (text + 0x20) >> 2);
		field("ADDKPC _far", text + 0x2c, 16, 7, text2 - (text + 0x20) >> 2);
		field("BNOP _far", text + 0x30, 16, 12, text2 - (text + 0x20) >> 2);
		field("MVKH _far+0xfffc", text + 0x34, 7, 16, text2 + 0xfffc >> 16);
		field("MVK _far+0xfffc", text + 0x38, 7, 16, text2 + 0xfffc);
		field("BNOP _start, compact packet", text2 + 0x08, 16, 12, text - text2 >> 1);

		check("word _var+4", var + 4, getInt(toAddr(cinit)));
		check("word .cinit+4", cinit + 4, getInt(toAddr(cinit + 4)));
		check("word _start", text, getInt(toAddr(cinit + 8)));
		check("halfword _far+2", text2 + 2, getShort(toAddr(cinit + 0xc)));
		check("halfword _helper-_start", 0x60, getShort(toAddr(cinit + 0xe)));

		// A value that does not fit is reported and leaves the field alone.
		check("byte _var", 8, getByte(toAddr(cinit + 0x10)));
		int failed = 0;
		var relocations = currentProgram.getRelocationTable().getRelocations();
		while (relocations.hasNext()) {
			Relocation relocation = relocations.next();
			if (relocation.getStatus() != Relocation.Status.FAILURE &&
				relocation.getStatus() != Relocation.Status.UNSUPPORTED) continue;
			failed++;
			check("failed relocation", cinit + 0x10, relocation.getAddress().getOffset());
		}
		check("failed relocations", 1, failed);

		for (String name : new String[] { "_start", "_helper", "_far" }) {
			Function function = getFunctionAt(toAddr(at(name)));
			if (function == null || !function.getName().equals(name)) failures.add("no function " + name);
		}
		BigInteger page = currentProgram.getProgramContext()
				.getValue(currentProgram.getRegister("B14"), toAddr(text), false);
		check("B14", bss, page == null ? -1 : page.longValue());

		if (!failures.isEmpty()) throw new AssertionError(String.join("; ", failures));
		println("C6000_COFF_OBJECT_OK");
	}

	/** Analysis turns a called undefined symbol into a thunk of an external function. */
	private long at(String name) {
		List<Long> found = new ArrayList<>();
		for (Symbol symbol : currentProgram.getSymbolTable().getAllSymbols(true)) {
			if (symbol.getName().equals(name) && symbol.getAddress().isMemoryAddress()) {
				found.add(symbol.getAddress().getOffset());
			}
		}
		if (found.size() != 1) throw new AssertionError(found.size() + " symbols " + name);
		return found.get(0);
	}

	private void field(String what, long address, int position, int size, long expected) throws Exception {
		long mask = (1L << size) - 1;
		check(what, expected & mask, getInt(toAddr(address)) >>> position & mask);
	}

	private void check(String what, long expected, long actual) {
		if (expected != actual) {
			failures.add(what + ": expected " + Long.toHexString(expected) + ", got " + Long.toHexString(actual));
		}
	}
}
