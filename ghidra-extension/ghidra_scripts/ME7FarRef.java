// List MOV Rn,#lo / MOV Rm,#hi pairs that form each CPU address argument.
// ME7Imm only matches one 16-bit immediate, so a split pointer is invisible there.
// One line: the low MOV, the function entry, the function name, and both instructions.
// @category ME7
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;

public class ME7FarRef extends GhidraScript {
    private static final int WINDOW = 6;

    @Override
    public void run() throws Exception {
        if (getScriptArgs().length == 0) {
            println("usage: address...");
            return;
        }
        long[] want = new long[getScriptArgs().length];
        for (int i = 0; i < want.length; i++) {
            String a = getScriptArgs()[i];
            want[i] = Long.decode(a.startsWith("0x") || a.startsWith("0X") ? a : "0x" + a);
        }
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        int n = 0;
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            long at = ins.getAddress().getOffset();
            if (at < 0x800000) {
                continue;
            }
            long lo = movImm(ins);
            if (lo < 0) {
                continue;
            }
            Instruction next = ins.getNext();
            for (int k = 0; k < WINDOW && next != null; k++, next = next.getNext()) {
                long hi = movImm(next);
                if (hi < 0) {
                    continue;
                }
                long abs = (hi << 16) | (lo & 0xFFFF);
                /* Offset 0 matches every MOV #0, so a paged hit needs a real offset. */
                long paged = lo > 0 && lo < 0x4000 ? (hi << 14) | lo : -1;
                for (long target : want) {
                    if (abs != target && paged != target) {
                        continue;
                    }
                    Function fn = getFunctionContaining(ins.getAddress());
                    long entry = fn == null ? 0 : fn.getEntryPoint().getOffset();
                    String name = fn == null ? "-" : fn.getName();
                    println(String.format("%s entry:%s %s %s ; %s",
                        ins.getAddress(), entry == 0 ? "-" : String.format("0x%X", entry),
                        name, ins, next));
                    n++;
                }
            }
        }
        println(n + " far refs");
    }

    private static long movImm(Instruction ins) {
        if (ins == null || ins.getNumOperands() < 2) {
            return -1;
        }
        String mnem = ins.getMnemonicString();
        if (mnem == null || !mnem.equalsIgnoreCase("MOV")) {
            return -1;
        }
        Object[] ops = ins.getOpObjects(1);
        if (ops.length != 1 || !(ops[0] instanceof Scalar)) {
            return -1;
        }
        return ((Scalar) ops[0]).getUnsignedValue() & 0xFFFF;
    }
}
