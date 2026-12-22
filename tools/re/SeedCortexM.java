// Ghidra pre-script for raw nRF52840 application images: mark the vector table as data and create a
// function at every handler address it lists, so auto-analysis starts from all real entry points.
// @category HarpoonRx
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.mem.MemoryBlock;

public class SeedCortexM extends GhidraScript {
    @Override
    public void run() throws Exception {
        MemoryBlock blk = currentProgram.getMemory().getBlocks()[0];
        Address base = blk.getStart();
        long end = blk.getEnd().getOffset();
        int made = 0;
        for (int i = 1; i < 64; i++) {                       // 16 core + 48 nRF52840 IRQ vectors
            Address slot = base.add(4L * i);
            long v = getInt(slot) & 0xFFFFFFFFL;
            createLabel(slot, "vector_" + i, true);
            if ((v & 1) == 1 && v - 1 >= base.getOffset() && v - 1 <= end) {
                Address fn = toAddr(v - 1);
                disassemble(fn);
                if (getFunctionAt(fn) == null && createFunction(fn, i == 1 ? "Reset_Handler" : "vec" + i + "_handler") != null) {
                    made++;
                }
            }
        }
        println("seeded " + made + " vector-table functions");

        // Callbacks reached only through function pointers: any word-aligned literal that is an odd
        // (Thumb) address inside the image and lands on a function prologue (PUSH {..,lr} / PUSH.W)
        int ptrs = 0;
        for (long off = 0; off + 4 <= blk.getSize(); off += 4) {
            long v = getInt(base.add(off)) & 0xFFFFFFFFL;
            if ((v & 1) != 1) continue;
            long t = v - 1;
            if (t < base.getOffset() || t + 4 > end) continue;
            int h = getShort(toAddr(t)) & 0xFFFF;
            boolean push = (h & 0xFF00) == 0xB500 || h == 0xE92D;
            if (!push) continue;
            Address fn = toAddr(t);
            if (getFunctionAt(fn) != null || getFunctionContaining(fn) != null && !getFunctionContaining(fn).getEntryPoint().equals(fn)) {
                if (getFunctionAt(fn) != null) continue;
            }
            disassemble(fn);
            if (getFunctionAt(fn) == null && createFunction(fn, null) != null) ptrs++;
        }
        println("seeded " + ptrs + " pointer-referenced functions");
    }
}
