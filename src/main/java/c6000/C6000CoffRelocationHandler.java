/* ###
 * Copyright 2026 ghidra-c6000 contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package c6000;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.Deque;

import ghidra.app.util.bin.format.RelocationException;
import ghidra.app.util.bin.format.coff.CoffFileHeader;
import ghidra.app.util.bin.format.coff.CoffMachineType;
import ghidra.app.util.bin.format.coff.CoffRelocation;
import ghidra.app.util.bin.format.coff.CoffSectionHeader;
import ghidra.app.util.bin.format.coff.CoffSymbol;
import ghidra.app.util.bin.format.coff.relocation.CoffRelocationContext;
import ghidra.app.util.bin.format.coff.relocation.CoffRelocationHandler;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.reloc.RelocationResult;

/**
 * Applies the C6000 relocations of TI COFF object files (SPRAAO8, "Relocation Information").
 *
 * <p>TI fields already hold the value for the assembled layout, so an ordinary relocation
 * adds the distance its target moved. Symbol index -1 means the relocated section itself.
 * The 4000h types are a small stack machine: several entries at one address compute a value
 * and the last stores it. Instruction fields are those of SPRUFE8B; PC-relative fields count
 * from the fetch packet, which keeps its alignment when Ghidra places a section.
 */
public class C6000CoffRelocationHandler implements CoffRelocationHandler {
	private static final int F_EXEC = 0x0002;

	private static final int R_ABS = 0x0000;
	private static final int R_RELBYTE = 0x000F;
	private static final int R_RELWORD = 0x0010;
	private static final int R_RELLONG = 0x0011;
	private static final int R_C60BASE = 0x0050;
	private static final int R_C60PCR21 = 0x0052;
	private static final int R_C60PCR10 = 0x0053;
	private static final int R_C60LO16 = 0x0054;
	private static final int R_C60HI16 = 0x0055;
	private static final int R_C60S16 = 0x0057;
	private static final int R_C60PCR7 = 0x0070;
	private static final int R_C60PCR12 = 0x0071;
	/** Not in SPRAAO8. TI tools put it at a section's start, with an alignment in the extended field. */
	private static final int R_C60ALIGN = 0x0076;

	private static final int RE_ADD = 0x4000;
	private static final int RE_SUB = 0x4001;
	private static final int RE_NEG = 0x4002;
	private static final int RE_MPY = 0x4003;
	private static final int RE_SR = 0x4006;
	private static final int RE_ASR = 0x4007;
	private static final int RE_SL = 0x4008;
	private static final int RE_AND = 0x4009;
	private static final int RE_OR = 0x400A;
	private static final int RE_XOR = 0x400B;
	private static final int RE_NOTB = 0x400C;
	private static final int RE_USTFLD = 0x400F;
	private static final int RE_SSTFLD = 0x4010;
	private static final int RE_PUSH = 0x4011;
	private static final int RE_PUSHSK = 0x4012;
	private static final int RE_PUSHUK = 0x4013;
	private static final int RE_DUP = 0x4015;
	private static final int RE_XSTFLD = 0x4016;

	/** Not in SPRAAO8. TI tools use these to tie debug records to code; the bytes are already final. */
	private static final int DEBUG_FIRST = 0x5000;
	private static final int DEBUG_LAST = 0x5002;

	private static final String STACK = "C6000 stack";
	private static final String STACK_ADDRESS = "C6000 stack address";
	private static final String DATA_PAGE = "C6000 data page";

	/**
	 * The file being relocated. Ghidra 12.1's context does not expose it, but Ghidra makes a
	 * new handler for each file and asks it about that file first.
	 */
	private CoffFileHeader header;

	@Override
	public boolean canRelocate(CoffFileHeader fileHeader) {
		header = fileHeader;
		return fileHeader.getMachine() == CoffMachineType.IMAGE_FILE_MACHINE_TI_TMS320C6000;
	}

	@Override
	public RelocationResult relocate(Address address, CoffRelocation relocation,
			CoffRelocationContext context) throws MemoryAccessException, RelocationException {
		int type = Short.toUnsignedInt(relocation.getType());
		// A linked file keeps relocations only for relinking; its fields are final.
		if ((header.getFlags() & F_EXEC) != 0 || type == R_ABS || type == R_C60ALIGN ||
			type >= DEBUG_FIRST && type <= DEBUG_LAST) {
			return RelocationResult.SKIPPED;
		}
		if (type >= RE_ADD && type <= RE_XSTFLD) return expression(address, type, relocation, context);

		Memory memory = context.getProgram().getMemory();
		switch (type) {
			case R_RELBYTE -> {
				long value = (memory.getByte(address) & 0xff) + moved(relocation, context);
				checkFits(value, 8, false);
				memory.setByte(address, (byte) value);
				return new RelocationResult(Status.APPLIED, 1);
			}
			case R_RELWORD -> {
				long value = (memory.getShort(address) & 0xffff) + moved(relocation, context);
				checkFits(value, 16, false);
				memory.setShort(address, (short) value);
				return new RelocationResult(Status.APPLIED, 2);
			}
			case R_RELLONG -> {
				memory.setInt(address, memory.getInt(address) + (int) moved(relocation, context));
				return new RelocationResult(Status.APPLIED, 4);
			}
			default -> {
				return instruction(address, type, relocation, context);
			}
		}
	}

	private RelocationResult instruction(Address address, int type, CoffRelocation relocation,
			CoffRelocationContext context) throws MemoryAccessException, RelocationException {
		Memory memory = context.getProgram().getMemory();
		int word = memory.getInt(address);
		int position;
		int size;
		long value;
		switch (type) {
			case R_C60LO16, R_C60S16 -> {
				position = 7;
				size = 16;
				value = signed(word, position, size) + moved(relocation, context);
				if (type == R_C60S16) checkFits(value, size, true);
			}
			case R_C60HI16 -> {
				// The extended field keeps the low half, whose carry reaches this one.
				position = 7;
				size = 16;
				long assembled = (long) unsigned(word, position, size) << 16 |
					Short.toUnsignedInt(relocation.getExtendedAddress());
				value = assembled + moved(relocation, context) >> 16;
			}
			case R_C60BASE -> {
				position = 8;
				size = 15;
				long distance = moved(relocation, context) - dataPage(context);
				value = unsigned(word, position, size) + scaled(distance, accessShift(word));
				checkFits(value, size, false);
			}
			case R_C60PCR21, R_C60PCR10, R_C60PCR7, R_C60PCR12 -> {
				position = switch (type) {
					case R_C60PCR21 -> 7;
					case R_C60PCR10 -> 13;
					default -> 16;
				};
				size = switch (type) {
					case R_C60PCR21 -> 21;
					case R_C60PCR10 -> 10;
					case R_C60PCR7 -> 7;
					default -> 12;
				};
				// BNOP counts halfwords in a fetch packet with a compact header (SPRUFE8B 3.10.2).
				int shift = type == R_C60PCR12 && hasCompactHeader(memory, address) ? 1 : 2;
				long distance = moved(relocation, context) - moved(context.getSection());
				value = signed(word, position, size) + scaled(distance, shift);
				checkFits(value, size, true);
			}
			default -> {
				return RelocationResult.UNSUPPORTED;
			}
		}
		memory.setInt(address, insert(word, position, size, value));
		return new RelocationResult(Status.APPLIED, 4);
	}

	private RelocationResult expression(Address address, int type, CoffRelocation relocation,
			CoffRelocationContext context) throws MemoryAccessException, RelocationException {
		Deque<Integer> stack = stack(address, context);
		switch (type) {
			case RE_PUSH -> stack.push((int) symbolValue(relocation, context));
			case RE_PUSHSK, RE_PUSHUK -> stack.push((int) relocation.getSymbolIndex());
			case RE_DUP -> {
				int top = pop(stack);
				stack.push(top);
				stack.push(top);
			}
			case RE_NEG -> stack.push(-pop(stack));
			case RE_NOTB -> stack.push(~pop(stack));
			case RE_ADD, RE_SUB, RE_MPY, RE_SR, RE_ASR, RE_SL, RE_AND, RE_OR, RE_XOR -> {
				int right = pop(stack);
				int left = pop(stack);
				stack.push(switch (type) {
					case RE_ADD -> left + right;
					case RE_SUB -> left - right;
					case RE_MPY -> left * right;
					case RE_SR -> left >>> right;
					case RE_ASR -> left >> right;
					case RE_SL -> left << right;
					case RE_AND -> left & right;
					case RE_OR -> left | right;
					default -> left ^ right;
				});
			}
			case RE_USTFLD, RE_SSTFLD, RE_XSTFLD -> {
				return store(address, type, (int) relocation.getSymbolIndex(), pop(stack), context);
			}
			default -> {
				return RelocationResult.UNSUPPORTED;
			}
		}
		return RelocationResult.PARTIAL;
	}

	/** The index field gives the container size, field size and lowest bit, one byte each. */
	private static RelocationResult store(Address address, int type, int field, int value,
			CoffRelocationContext context) throws MemoryAccessException, RelocationException {
		int container = field >> 16 & 0xff;
		int size = field >> 8 & 0xff;
		int position = field & 0xff;
		if (container != 8 && container != 16 && container != 32 || size == 0 ||
			position + size > container) {
			throw new RelocationException("bad relocation field 0x" + Integer.toHexString(field));
		}
		if (type == RE_USTFLD) checkFits(Integer.toUnsignedLong(value), size, false);
		if (type == RE_SSTFLD) checkFits(value, size, true);
		Memory memory = context.getProgram().getMemory();
		switch (container) {
			case 8 -> memory.setByte(address,
				(byte) insert(memory.getByte(address), position, size, value));
			case 16 -> memory.setShort(address,
				(short) insert(memory.getShort(address), position, size, value));
			default -> memory.setInt(address, insert(memory.getInt(address), position, size, value));
		}
		return new RelocationResult(Status.APPLIED, container / 8);
	}

	/** An expression's entries share one address, so another address starts a new stack. */
	@SuppressWarnings("unchecked")
	private static Deque<Integer> stack(Address address, CoffRelocationContext context) {
		if (!address.equals(context.getContextValue(STACK_ADDRESS))) {
			context.putContextValue(STACK_ADDRESS, address);
			context.putContextValue(STACK, new ArrayDeque<Integer>());
		}
		return (Deque<Integer>) context.getContextValue(STACK);
	}

	private static int pop(Deque<Integer> stack) throws RelocationException {
		if (stack.isEmpty()) throw new RelocationException("relocation expression has too few operands");
		return stack.pop();
	}

	/** How far the relocation's target moved from the address its field was assembled for. */
	private long moved(CoffRelocation relocation, CoffRelocationContext context)
			throws RelocationException {
		if ((int) relocation.getSymbolIndex() == -1) return moved(context.getSection());
		CoffSymbol symbol = symbol(relocation);
		int section = symbol.getSectionNumber();
		if (section == 0) return external(symbol, relocation, context);
		return section < 0 ? 0 : moved(section(section));
	}

	/** Ghidra places a section by moving its physical address and leaves the virtual one. */
	private static long moved(CoffSectionHeader section) {
		return section.getVirtualAddress() != 0 ? 0 : Integer.toUnsignedLong(section.getPhysicalAddress());
	}

	private long symbolValue(CoffRelocation relocation, CoffRelocationContext context)
			throws RelocationException {
		CoffSymbol symbol = symbol(relocation);
		int section = symbol.getSectionNumber();
		if (section == 0) return external(symbol, relocation, context);
		// The loader moves every symbol with its section except the section symbols.
		return symbol.isSection() && section > 0 ? moved(section(section)) : symbol.getValue();
	}

	private long external(CoffSymbol symbol, CoffRelocation relocation, CoffRelocationContext context)
			throws RelocationException {
		// TI's linker defines $bss as the start of .bss. Startup code loads B14 from it.
		return "$bss".equals(symbol.getName()) ? dataPage(context)
				: context.getSymbolAddress(relocation).getOffset();
	}

	private CoffSymbol symbol(CoffRelocation relocation) throws RelocationException {
		CoffSymbol symbol = header.getSymbolAtIndex(relocation.getSymbolIndex());
		if (symbol == null) {
			throw new RelocationException("no symbol at index " + relocation.getSymbolIndex());
		}
		return symbol;
	}

	private CoffSectionHeader section(int number) throws RelocationException {
		var sections = header.getSections();
		if (number > sections.size()) throw new RelocationException("no section " + number);
		return sections.get(number - 1);
	}

	/** B14 holds the start of .bss in TI's COFF ABI. Tell analysis so, once code relies on it. */
	private long dataPage(CoffRelocationContext context) throws RelocationException {
		Object known = context.getContextValue(DATA_PAGE);
		if (known != null) return (Long) known;
		for (CoffSectionHeader section : header.getSections()) {
			if (!".bss".equals(section.getName())) continue;
			long base = Integer.toUnsignedLong(section.getPhysicalAddress());
			context.putContextValue(DATA_PAGE, base);
			setDataPage(context.getProgram(), base);
			return base;
		}
		throw new RelocationException("no .bss section to give the data page address");
	}

	private static void setDataPage(Program program, long base) throws RelocationException {
		Register register = program.getRegister("B14");
		try {
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				if (!block.isExecute() || !block.isInitialized()) continue;
				program.getProgramContext()
						.setValue(register, block.getStart(), block.getEnd(), BigInteger.valueOf(base));
			}
		}
		catch (ContextChangeException e) {
			throw new RelocationException("cannot set the data page register: " + e.getMessage());
		}
	}

	/** Bits 4-6 select the access size of both long load/store and ADDAB/ADDAH/ADDAW. */
	private static int accessShift(int word) {
		return switch (word >> 4 & 7) {
			case 1, 2, 3 -> 0;
			case 0, 4, 5 -> 1;
			default -> 2;
		};
	}

	private static boolean hasCompactHeader(Memory memory, Address address) throws MemoryAccessException {
		Address last = address.getNewAddress(address.getOffset() & ~31L | 28);
		return memory.contains(last) && memory.getInt(last) >>> 28 == 0xE;
	}

	private static long scaled(long distance, int shift) throws RelocationException {
		if ((distance & (1L << shift) - 1) != 0) {
			throw new RelocationException("target is not aligned for this instruction");
		}
		return distance >> shift;
	}

	private static int unsigned(int word, int position, int size) {
		return word >>> position & mask(size);
	}

	private static int signed(int word, int position, int size) {
		return word << 32 - position - size >> 32 - size;
	}

	private static int insert(int word, int position, int size, long value) {
		return word & ~(mask(size) << position) | ((int) value & mask(size)) << position;
	}

	private static int mask(int size) {
		return -1 >>> 32 - size;
	}

	private static void checkFits(long value, int size, boolean signed) throws RelocationException {
		long low = signed ? -(1L << size - 1) : 0;
		if (value < low || value >= low + (1L << size)) {
			throw new RelocationException("target is out of range for a " + size + "-bit field");
		}
	}
}
