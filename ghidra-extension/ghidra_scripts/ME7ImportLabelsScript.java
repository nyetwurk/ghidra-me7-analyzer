//Import labels from a TSV with header columns addr, name, size, comment (addr in hex).
//The first name at an address becomes primary; size 1 or 2 applies byte/word data where
//the address is still undefined. A comment containing "me7info function" or
//"me7info caller" is a needle entry: disassemble it and create a function, splitting
//it out of a function that already contains the address. Then adds data references
//from MOV Rn,#imm map pointers (page from a following MOV Rm,#page, else from DPP)
//to imported labels in flash.
//Headless: pass the TSV path as the script argument.
//@category ME7
//@menupath Tools.ME7.Import Labels

import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class ME7ImportLabelsScript extends GhidraScript {

	private static final long FLASH = 0x800000;

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		File file = args.length > 0 ? new File(args[0]) : askFile("Labels TSV", "Import");
		List<String> lines = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
		List<String> cols = Arrays.asList(lines.get(0).split("\t"));
		int ai = cols.indexOf("addr"), ni = cols.indexOf("name");
		int si = cols.indexOf("size"), ci = cols.indexOf("comment");
		if (ai < 0 || ni < 0) {
			printerr("TSV needs addr and name columns");
			return;
		}
		SymbolTable st = currentProgram.getSymbolTable();
		Listing listing = currentProgram.getListing();
		int labels = 0, typed = 0, skipped = 0;
		Set<Address> funcs = new LinkedHashSet<>();
		for (String line : lines.subList(1, lines.size())) {
			monitor.checkCancelled();
			String[] f = line.split("\t", -1);
			Address a = toAddr(Long.decode(f[ai]));
			if (!currentProgram.getMemory().contains(a)) {
				skipped++;
				continue;
			}
			Symbol prev = st.getPrimarySymbol(a);
			Symbol s = st.createLabel(a, f[ni], SourceType.IMPORTED);
			if (prev == null || prev.getSource() == SourceType.DEFAULT) {
				s.setPrimary();
			}
			labels++;
			if (ci >= 0 && !f[ci].isEmpty()) {
				String old = listing.getComment(CommentType.EOL, a);
				String add = f[ni] + ": " + f[ci];
				if (old == null || !old.contains(add)) {
					listing.setComment(a, CommentType.EOL, old == null ? add : old + "\n" + add);
				}
			}
			if (ci >= 0 && (f[ci].contains("me7info function") || f[ci].contains("me7info caller"))) {
				funcs.add(a);
			}
			int size = si >= 0 && !f[si].isEmpty() ? Integer.parseInt(f[si]) : 0;
			if ((size == 1 || size == 2) && listing.isUndefined(a, a.add(size - 1))) {
				try {
					createData(a, size == 1 ? ByteDataType.dataType : WordDataType.dataType);
					typed++;
				}
				catch (Exception e) {
					// address overlaps code or other data
				}
			}
		}
		int functions = ensureFunctions(new ArrayList<>(funcs));
		println(String.format(
			"ME7ImportLabels: %d labels, %d typed, %d functions, %d outside memory (%s)",
			labels, typed, functions, skipped, file.getName()));
		println("ME7ImportLabels: " + addPointerRefs() + " map pointer references");
	}

	/** Create a function at each needle entry, highest address first so a later entry is already split off. */
	private int ensureFunctions(List<Address> entries) throws Exception {
		entries.sort((a, b) -> Long.compare(b.getOffset(), a.getOffset()));
		SymbolTable st = currentProgram.getSymbolTable();
		int made = 0;
		for (Address a : entries) {
			monitor.checkCancelled();
			if (getFunctionAt(a) != null) {
				continue;
			}
			Symbol primary = st.getPrimarySymbol(a);
			String needle = primary != null && primary.getSource() != SourceType.DEFAULT
					? primary.getName() : null;
			try {
				splitContaining(a);
				disassemble(a);
				Function fn = createFunction(a, null);
				if (fn == null) {
					continue;
				}
				made++;
				if (needle != null && needle.equals(fn.getName())) {
					fn.setName(null, SourceType.DEFAULT);
					st.createLabel(a, needle, SourceType.IMPORTED);
				}
			}
			catch (Exception e) {
				printerr("ME7ImportLabels: function " + a + ": " + e.getMessage());
			}
		}
		return made;
	}

	/** Drop this address through the end of its range from the function that contains it. */
	private void splitContaining(Address a) throws Exception {
		Function outer = getFunctionContaining(a);
		if (outer == null || outer.getEntryPoint().equals(a)) {
			return;
		}
		AddressSet keep = new AddressSet(outer.getBody());
		AddressRange range = keep.getRangeContaining(a);
		if (range != null) {
			keep.delete(a, range.getMaxAddress());
		}
		if (!keep.contains(outer.getEntryPoint())) {
			removeFunction(outer);
			return;
		}
		outer.setBody(keep);
	}

	private int addPointerRefs() throws Exception {
		MemoryBlock flash = currentProgram.getMemory().getBlock(toAddr(FLASH));
		if (flash == null) {
			return 0;
		}
		long pageLo = FLASH >> 14, pageHi = flash.getEnd().getOffset() >> 14;
		Register[] dpp = new Register[4];
		for (int i = 0; i < 4; i++) {
			dpp[i] = currentProgram.getRegister("DPP" + i);
		}
		SymbolTable st = currentProgram.getSymbolTable();
		int refs = 0;
		long extpPage = -1;
		int extpRemain = 0;
		for (Instruction insn : currentProgram.getListing().getInstructions(flash.getStart(), true)) {
			monitor.checkCancelled();
			if (!flash.contains(insn.getAddress())) {
				break;
			}
			if (insn.getMnemonicString().equalsIgnoreCase("extp") && insn.getNumOperands() >= 2) {
				Scalar sp = insn.getScalar(0);
				Scalar sc = insn.getScalar(1);
				if (sp != null && sc != null) {
					long pv = sp.getUnsignedValue() & 0x3FF;
					if (pv >= pageLo && pv <= pageHi) {
						extpPage = pv;
						extpRemain = (int) sc.getUnsignedValue();
						continue;
					}
				}
			}
			long activeExtpPage = extpRemain > 0 ? extpPage : -1;
			if (extpRemain > 0) {
				extpRemain--;
			}

			long imm = movImm(insn);
			if (imm < 0 || (imm >= pageLo && imm <= pageHi)) {
				continue;
			}
			long page = -1;
			Instruction n = insn.getNext();
			for (int k = 0; k < 4 && n != null && movImm(n) >= 0; k++, n = n.getNext()) {
				long v = movImm(n);
				if (v >= pageLo && v <= pageHi) {
					page = v;
					break;
				}
			}
			if (page < 0 && activeExtpPage >= 0) {
				page = activeExtpPage;
			}
			long target;
			if (page >= 0 && imm < 0x4000) {
				target = page << 14 | imm;
			}
			else if (activeExtpPage >= 0 && imm >= 0x4000) {
				target = activeExtpPage << 14 | (imm & 0x3FFF);
			}
			else {
				BigInteger p = currentProgram.getProgramContext()
						.getValue(dpp[(int) (imm >> 14)], insn.getAddress(), false);
				if (p == null) {
					continue;
				}
				target = p.longValue() << 14 | (imm & 0x3FFF);
			}
			Address t = toAddr(target);
			Symbol s = st.getPrimarySymbol(t);
			if (flash.contains(t) && s != null && s.getSource() == SourceType.IMPORTED) {
				currentProgram.getReferenceManager()
						.addMemoryReference(insn.getAddress(), t, RefType.DATA, SourceType.ANALYSIS, 1);
				refs++;
			}
		}
		return refs;
	}

	/** Immediate of MOV Rn,#imm16, or -1. */
	private static long movImm(Instruction insn) {
		if (!insn.getMnemonicString().equalsIgnoreCase("mov") || insn.getNumOperands() != 2 ||
			insn.getRegister(0) == null) {
			return -1;
		}
		Scalar s = insn.getScalar(1);
		return s == null ? -1 : s.getUnsignedValue() & 0xFFFF;
	}
}
