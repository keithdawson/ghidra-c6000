// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Check the DM6446 memory map on tests/fixtures/dm6446-profile.py, imported as C6000:LE:32:dm6446.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;

public class C6000Dm6446ProfileTest extends GhidraScript {
	private int checks;

	@Override
	protected void run() throws Exception {
		block(0x00800000L, "L2RAM", 0x10000, false);
		block(0x00f04000L, "L1DRAM", 0xc000, false);
		block(0x01840000L, "MEMSYS", 0x10000, true);
		block(0x01c00000L, "EDMA3CC", 0x10000, true);
		block(0x01c40000L, "SYSTEM", 0x800, true);
		symbol(0x01800040L, "INTC_EVTCLR0");
		symbol(0x01840000L, "CACHE_L2CFG");
		symbol(0x01c21410L, "TIMER0_TIM12");
		symbol(0x01c40010L, "SYSTEM_INTGEN");
		symbol(0x01c40910L, "PLLC1_PLLM");

		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			DecompileResults results = decompiler.decompileFunction(getFunctionAt(toAddr(0x1000L)), 30, monitor);
			String c = results.decompileCompleted() ? results.getDecompiledFunction().getC() : results.getErrorMessage();
			require(c.contains("SYSTEM_INTGEN"), "decompiled read does not name the register: " + c);
		}
		finally {
			decompiler.dispose();
		}
		println("C6000_DM6446_PROFILE_OK checks=" + checks);
	}

	private void block(long at, String name, long size, boolean isVolatile) {
		MemoryBlock block = getMemoryBlock(toAddr(at));
		require(block != null && block.getName().equals(name) && block.getStart().getOffset() == at &&
			block.getSize() == size && block.isVolatile() == isVolatile && !block.isInitialized(),
			"block " + name + ": " + block);
	}

	private void symbol(long at, String name) {
		Address address = toAddr(at);
		Symbol symbol = getSymbolAt(address);
		require(symbol != null && symbol.getName().equals(name), "symbol at " + address + ": " + symbol);
	}

	private void require(boolean condition, String message) {
		if (!condition) throw new AssertionError(message);
		checks++;
	}
}
