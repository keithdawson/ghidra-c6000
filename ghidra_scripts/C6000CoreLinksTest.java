// SPDX-License-Identifier: Apache-2.0
// @category C6000
// Find the DSPLink handoffs of tests/fixtures/core-links.py. Usage: <arm.bin> <symbols.tsv>.

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.TreeSet;

import c6000.C6000CoreLinks;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;

public class C6000CoreLinksTest extends GhidraScript {
	private static final int CODE_SIZE = 0x400, DATA_SIZE = 0x200;
	private int checks;

	@Override
	protected void run() throws Exception {
		List<String> symbols = Files.readAllLines(Path.of(getScriptArgs()[1]));
		name(currentProgram, "dsp", symbols);
		for (String row : symbols)
			if (row.startsWith("dsp-label\t")) createLabel(toAddr(row.split("\t")[2]), row.split("\t")[1], true);
		analyzeChanges(currentProgram);
		Program arm = arm(Files.readAllBytes(Path.of(getScriptArgs()[0])), symbols);
		try {
			long armVersion = arm.getModificationNumber(), dspVersion = currentProgram.getModificationNumber();
			var result = C6000CoreLinks.find(arm, currentProgram, monitor);
			require(armVersion == arm.getModificationNumber() && dspVersion == currentProgram.getModificationNumber(),
				"the search changed a program");

			var found = new TreeSet<String>();
			for (var link : result.links()) {
				found.add(String.join(" ", link.handoff(), link.direction().name(), link.arm().call(),
					link.dsp().function(), link.dsp().call(), link.confidence().name()));
				require(arm.getListing().getInstructionAt(link.arm().address()).getFlowType().isCall(), "ARM end is not a call: " + link);
				require(getInstructionAt(link.dsp().address()) != null, "DSP end is not an instruction: " + link);
			}
			require(found.equals(new TreeSet<>(List.of(
				"DSP start TO_DSP PROC_start _c_int00 entry point LIKELY",
				"Channel 0 TO_DSP CHNL_issue execute SIO_reclaim LIKELY",
				"Channel 1 TO_ARM CHNL_reclaim execute SIO_issue LIKELY",
				"Channel 2 TO_ARM CHNL_reclaim direct SIO_put CERTAIN",
				"Queue request TO_DSP MSGQ_put get_message MSGQ_get CERTAIN",
				"Queue reply TO_ARM MSGQ_get serve MSGQ_put CERTAIN",
				"Queue idle TO_DSP MSGQ_locate connect MSGQ_open CERTAIN",
				"Channel 3 TO_DSP CHNL_issue more SIO_reclaim CERTAIN",
				"Queue control TO_DSP MSGQ_put more MSGQ_get CERTAIN"))) && result.links().size() == 9,
				"links: " + result.links() + " notes: " + result.notes());
			require(result.notes().equals(List.of(
				"ARM code uses channel 5, but no DSP stream call was found for it.",
				"1 ARM message call could not be tied to a queue name: MSGQ_get at 0000834c in other_queue.",
				"ARM code sends to queue nobody, but no DSP code that receives from it was found.")),
				"notes: " + result.notes());

			// Filling and reading, on the side where the link's direction puts each.
			require(uses(result, "Channel 0").equals("arm_main WRITES store, fill WRITES store > double READS load, execute READS load"), uses(result, "Channel 0"));
			require(uses(result, "Channel 1").equals("drain READS load > double WRITES store, execute WRITES store"), uses(result, "Channel 1"));
			require(uses(result, "Queue request").equals("arm_send WRITES store > serve READS load"), uses(result, "Queue request"));
			require(uses(result, "Queue reply").equals("arm_receive READS load > serve WRITES store"), uses(result, "Queue reply"));

			var map = result.map();
			require(map.source().startsWith("DSPLink table at 00009010"), map.source());
			require(map.regions().size() == 3, "regions: " + map.regions());
			require(map.armToDsp(0x5c7f8010L).getAsLong() == 0x107f8010L, "ARM to DSP address");
			require(map.dspToArm(0x10807fffL).getAsLong() == 0x5c807fffL, "DSP to ARM address");
			require(map.dspToArm(0x10808000L).isEmpty(), "address past the end of a region");

			try {
				C6000CoreLinks.find(currentProgram, arm, monitor);
				throw new AssertionError("accepted the programs in the wrong order");
			}
			catch (IllegalArgumentException expected) {
				checks++;
			}
		}
		finally {
			arm.release(this);
		}
		println("C6000_CORE_LINKS_OK checks=" + checks);
	}

	private static String uses(C6000CoreLinks.Result result, String handoff) {
		var link = result.links().stream().filter(l -> l.handoff().equals(handoff)).findFirst().orElseThrow();
		return names(link.armUses()) + " > " + names(link.dspUses());
	}

	private static String names(List<C6000CoreLinks.Use> uses) {
		return String.join(", ", uses.stream().map(u -> u.function() + " " + u.access() + " " + u.how()).sorted().toList());
	}

	private Program arm(byte[] image, List<String> symbols) throws Exception {
		String endian = currentProgram.getLanguage().isBigEndian() ? "BE" : "LE";
		var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("ARM:" + endian + ":32:v8"));
		var program = new ProgramDB("arm", language, language.getDefaultCompilerSpec(), this);
		int transaction = program.startTransaction("Synthetic ARM program");
		try {
			var space = program.getAddressFactory().getDefaultAddressSpace();
			var code = Arrays.copyOf(image, CODE_SIZE);
			var data = Arrays.copyOfRange(image, CODE_SIZE, CODE_SIZE + DATA_SIZE);
			var offsets = Arrays.copyOfRange(image, CODE_SIZE + DATA_SIZE, image.length);
			program.getMemory().createInitializedBlock("code", space.getAddress(0x8000),
				new ByteArrayInputStream(code), code.length, monitor, false).setPermissions(true, false, true);
			program.getMemory().createInitializedBlock("data", space.getAddress(0x9000),
				new ByteArrayInputStream(data), data.length, monitor, false).setWrite(true);
			program.getMemory().createInitializedBlock(".got", space.getAddress(0x9400),
				new ByteArrayInputStream(offsets), offsets.length, monitor, false).setWrite(true);
			name(program, "arm", symbols);
			analyzeAll(program);
		}
		finally {
			program.endTransaction(transaction, true);
		}
		return program;
	}

	private void name(Program program, String core, List<String> symbols) throws Exception {
		for (String row : symbols) {
			String[] f = row.split("\t");
			if (!f[0].equals(core)) continue;
			Address at = program.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseLong(f[2], 16));
			new DisassembleCommand(new AddressSet(at), null, true).applyTo(program, monitor);
			if (program.getFunctionManager().getFunctionAt(at) == null) new CreateFunctionCmd(at).applyTo(program, monitor);
			Function function = program.getFunctionManager().getFunctionAt(at);
			require(function != null, "no function at " + at);
			function.setName(f[1], SourceType.USER_DEFINED);
		}
	}

	private void require(boolean condition, String message) {
		if (!condition) throw new AssertionError(message);
		checks++;
	}
}
