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
		symbol(0x01c0035cL, "EDMA3CC_DRAEH3");
		symbol(0x01c0047cL, "EDMA3CC_Q1E15");
		symbol(0x01c01094L, "EDMA3CC_QSECR");
		symbol(0x01c04ffcL, "EDMA3CC_PARAM127_CCNT");
		symbol(0x01c107d4L, "EDMA3TC1_DFMPPRXY3");
		symbol(0x01c40048L, "SYSTEM_VDD3P3V_PWDN");
		symbol(0x01c41aa0L, "PSC_MDCTL40");
		symbol(0x11114000L, "VICP_IMXCMDBUF");
		symbol(0x01cdf900L, "VICP_BUFSW");
		symbol(0x01cdfa40L, "VICP_INTC_AERR");
		symbol(0x01cdfc10L, "VICP_CFG_WDATA");
		symbol(0x01cdfd08L, "VICP_IMX_INTR_EN");
		symbol(0x01cdff08L, "VICP_SEQ_BOOT");
		symbol(0x01cdfe5aL, "VICP_VLCD_CTL");
		symbol(0x01cdfe8aL, "VICP_VLCD_NRBITS_THRED");
		require(getMemoryBlock(toAddr(0x00100000L)) == null, "a block at the VICP's local address");

		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.openProgram(currentProgram);
			String[] names = { "SYSTEM_INTGEN", "EDMA3CC_PARAM5_DST", "EDMA3CC_SHADOW1_IPR", "PSC_MDSTAT39",
				"ASP_PCR", "VICP_CFG_SEQDATA", "VICP_SEQ_CTRL",
				"VICP_VLCD_MODE" };
			for (int k = 0; k < names.length; k++) {
				Address entry = toAddr(0x1000L + 0x20 * k);
				disassemble(entry);
				if (getFunctionAt(entry) == null) createFunction(entry, null);
				DecompileResults results = decompiler.decompileFunction(getFunctionAt(entry), 30, monitor);
				String c = results.decompileCompleted() ? results.getDecompiledFunction().getC() : results.getErrorMessage();
				require(c.contains("= " + names[k] + ";"), "decompiled read does not name " + names[k] + ": " + c);
			}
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
