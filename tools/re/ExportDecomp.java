// Ghidra post-script: decompile every function and write the C to the file given as the first script
// argument, each preceded by "// ===== <name> @ <address>". Second argument (optional): a file that
// receives "address<TAB>name<TAB>size" for every function.
// @category HarpoonRx
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.FileWriter;
import java.io.PrintWriter;

public class ExportDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        int ok = 0, bad = 0;
        try (PrintWriter pw = new PrintWriter(new FileWriter(args[0]));
             PrintWriter idx = args.length > 1 ? new PrintWriter(new FileWriter(args[1])) : null) {
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                if (idx != null) idx.printf("%s\t%s\t%d%n", f.getEntryPoint(), f.getName(), f.getBody().getNumAddresses());
                DecompileResults r = di.decompileFunction(f, 90, monitor);
                pw.println("// ===== " + f.getName() + " @ " + f.getEntryPoint());
                if (r != null && r.decompileCompleted()) { pw.println(r.getDecompiledFunction().getC()); ok++; }
                else { pw.println("// decompile failed: " + (r == null ? "null" : r.getErrorMessage())); bad++; }
            }
        }
        di.dispose();
        println("decompiled " + ok + " functions, " + bad + " failed");
    }
}
