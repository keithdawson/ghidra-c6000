// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Where the DSP's memory appears to the ARM, and at which address the DSP uses it. */
public final class C6000CoreMap {
    /** One region; {@code arm} is a physical address, which ARM Linux code does not use directly. */
    public record Region(String name, long arm, long dsp, long size) {
        public boolean containsDsp(long address) { return Long.compareUnsigned(address - dsp, size) < 0; }
        public boolean containsArm(long address) { return Long.compareUnsigned(address - arm, size) < 0; }
    }

    /** The memories both cores can address: DM6446 data manual SPRS283 Tables 2-2 to 2-4; DSPLink's CFG_DM6446GEM_SHMEM.c agrees on L2 and L1D. */
    private static final List<Region> DM6446 = List.of(
        new Region("ARM internal RAM (data)", 0x00008000L, 0x10008000L, 0x4000),
        new Region("DSP L2 RAM", 0x11800000L, 0x00800000L, 0x10000),
        new Region("DSP L1P RAM or cache", 0x11E08000L, 0x00E08000L, 0x8000),
        new Region("DSP L1D RAM and cache", 0x11F04000L, 0x00F04000L, 0x14000),
        new Region("DDR2", 0x80000000L, 0x80000000L, 0x10000000L));

    private static final int NAME = 32;
    private static final int MAX_ENTRIES = 64;
    private static final long MAX_BLOCK = 64L << 20;

    private final List<Region> regions;
    private final String source;

    private C6000CoreMap(List<Region> regions, String source) {
        this.regions = List.copyOf(regions);
        this.source = source;
    }

    public List<Region> regions() { return regions; }
    public String source() { return source; }

    public OptionalLong armToDsp(long address) {
        return regions.stream().filter(r -> r.containsArm(address)).mapToLong(r -> address - r.arm() + r.dsp()).findFirst();
    }
    public OptionalLong dspToArm(long address) {
        return regions.stream().filter(r -> r.containsDsp(address)).mapToLong(r -> address - r.dsp() + r.arm()).findFirst();
    }

    /** The ARM program's own DSPLink table if it has one, else the DM6446 map if that DSP language is in use, else empty. */
    public static C6000CoreMap find(Program arm, Program dsp, TaskMonitor monitor) throws CancelledException {
        for (MemoryBlock block : arm.getMemory().getBlocks()) {
            monitor.checkCancelled();
            if (!block.isInitialized() || block.isExecute() || block.isOverlay() || block.getSize() > MAX_BLOCK) continue;
            byte[] bytes = new byte[(int) block.getSize()];
            try { block.getBytes(block.getStart(), bytes); }
            catch (MemoryAccessException unreadable) { continue; }
            var buffer = ByteBuffer.wrap(bytes).order(arm.getMemory().isBigEndian() ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN);
            for (int at = 0; at + 2 * NAME < bytes.length; at += 4) {
                if ((at & 0xffff) == 0) monitor.checkCancelled();
                var table = table(buffer, at);
                if (table.isEmpty()) continue;
                Address where = block.getStart().add(at);
                return new C6000CoreMap(table, "DSPLink table at " + where + " in " + arm.getName());
            }
        }
        if (dsp.getLanguage().getLanguageDescription().getVariant().equals("dm6446"))
            return new C6000CoreMap(DM6446, "TMS320DM6446 data manual");
        return new C6000CoreMap(List.of(), "No memory map found");
    }

    /**
     * DSPLink's LINKCFG_MemEntry array (linkcfgdefs.h): entry number, 32-byte name, ARM physical, DSP and ARM
     * virtual addresses, size and a shared flag. Releases after 1.65.00.03 append a "syncd" flag.
     */
    private static List<Region> table(ByteBuffer data, int at) {
        for (int stride : new int[] {60, 56}) {
            var found = new ArrayList<Region>();
            for (int index = 0; index < MAX_ENTRIES && at + (index + 1) * stride <= data.capacity(); index++) {
                Region region = entry(data, at + index * stride, index, stride);
                if (region == null) break;
                found.add(region);
            }
            // DSPLink itself needs reset, code and shared-memory entries.
            if (found.size() >= 3) return found;
        }
        return List.of();
    }

    private static Region entry(ByteBuffer data, int at, int index, int stride) {
        if (data.getInt(at) != index) return null;
        int length = 0;
        while (length < NAME && data.get(at + 4 + length) != 0) {
            byte c = data.get(at + 4 + length++);
            if (c <= ' ' || c > '~') return null;
        }
        if (length == 0 || length == NAME) return null;
        for (int pad = length; pad < NAME; pad++) if (data.get(at + 4 + pad) != 0) return null;
        int fields = at + 4 + NAME;
        long arm = Integer.toUnsignedLong(data.getInt(fields)), dsp = Integer.toUnsignedLong(data.getInt(fields + 4));
        long size = Integer.toUnsignedLong(data.getInt(fields + 12));
        for (int flag = fields + 16; flag < at + stride; flag += 4) if ((data.getInt(flag) & ~1) != 0) return null;
        if (size == 0 || arm + size > 1L << 32 || dsp + size > 1L << 32) return null;
        byte[] name = new byte[length];
        data.get(at + 4, name);
        return new Region(new String(name, StandardCharsets.US_ASCII), arm, dsp, size);
    }
}
