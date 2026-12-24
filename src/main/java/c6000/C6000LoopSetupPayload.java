// SPDX-License-Identifier: Apache-2.0
package c6000;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.InjectContext;
import ghidra.program.model.lang.InjectPayloadCallother;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** P-code of a loop's SPMASKed instructions, which run once although they stand in its body. */
public class C6000LoopSetupPayload extends InjectPayloadCallother {

    public C6000LoopSetupPayload(String source) {
        super(source);
    }

    @Override
    public boolean isFallThru() {
        return true;
    }

    @Override
    public PcodeOp[] getPcode(Program program, InjectContext context) throws IOException {
        List<Instruction> setup;
        try {
            setup = C6000HardwareLoops.setup(program, context.baseAddr);
        }
        catch (Exception e) {
            throw new IOException("C6000 loop setup: " + e.getMessage(), e);
        }
        var ops = new ArrayList<PcodeOp>();
        for (Instruction instruction : setup) {
            PcodeOp[] own = instruction.getPcode();
            Address next = instruction.getMaxAddress().next();
            for (int i = 0; i < own.length; i++) {
                Varnode[] inputs = own[i].getInputs().clone();
                int opcode = own[i].getOpcode();
                // A predicated instruction skips to the next one: here, past its own operations.
                if ((opcode == PcodeOp.BRANCH || opcode == PcodeOp.CBRANCH) && !inputs[0].isConstant()) {
                    if (!inputs[0].getAddress().equals(next)) throw new IOException("Branch in loop setup: " + instruction);
                    inputs[0] = new Varnode(program.getAddressFactory().getConstantAddress(own.length - i), 4);
                }
                ops.add(new PcodeOp(context.baseAddr, ops.size(), opcode, inputs, own[i].getOutput()));
            }
        }
        // A branch past the last instruction needs an operation to reach.
        var end = new Varnode(program.getRegister("C6000_PIPE_RET").getAddress(), 4);
        ops.add(new PcodeOp(context.baseAddr, ops.size(), PcodeOp.COPY, new Varnode[] { end }, end));
        return ops.toArray(PcodeOp[]::new);
    }
}
