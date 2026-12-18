// Ghidra script: decompile functions whose names contain any of the given patterns.
// Usage: -postScript DumpDecomp.java <outFile> <pattern1> [pattern2 ...]
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;

public class DumpDecomp extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("usage: DumpDecomp <outFile> [patterns...]");
            return;
        }
        String outPath = args[0];
        List<String> patterns = new ArrayList<>();
        for (int i = 1; i < args.length; i++) patterns.add(args[i]);
        if (patterns.isEmpty()) patterns.add("TaskManager::");

        DecompInterface di = new DecompInterface();
        di.toggleCCode(true);
        di.toggleSyntaxTree(true);
        di.setSimplificationStyle("decompile");
        di.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        PrintWriter pw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(outPath), "UTF-8"));
        int count = 0;
        for (Function f : fm.getFunctions(true)) {
            String n1 = f.getName();
            String n2 = f.getName(true);
            boolean match = false;
            for (String p : patterns) {
                if (n1.contains(p) || n2.contains(p)) { match = true; break; }
            }
            if (!match) continue;
            count++;
            pw.println("===== " + f.getEntryPoint() + " | " + n1 + " | " + n2 + " =====");
            try {
                DecompileResults res = di.decompileFunction(f, 120, monitor);
                if (res != null && res.decompileCompleted()) {
                    pw.println(res.getDecompiledFunction().getC());
                } else {
                    pw.println("// decompile failed: " + (res != null ? res.getErrorMessage() : "null"));
                }
            } catch (Exception e) {
                pw.println("// exception: " + e);
            }
            pw.println();
        }
        pw.close();
        di.dispose();
        println("Decompiled " + count + " functions to " + outPath);
    }
}
