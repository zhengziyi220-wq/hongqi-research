// Ghidra script: find string bytes and print/decompile functions referencing them.
// Usage: -postScript XrefsTo.java <outFile> <needle> [needle2 ...]
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;

public class XrefsTo extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            println("usage: XrefsTo <outFile> <needle> [...]");
            return;
        }
        String outPath = args[0];
        Memory mem = currentProgram.getMemory();
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        DecompInterface di = new DecompInterface();
        di.toggleCCode(true);
        di.openProgram(currentProgram);
        PrintWriter pw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(outPath), StandardCharsets.UTF_8), true);
        Set<Address> funcs = new LinkedHashSet<>();
        for (int a = 1; a < args.length; a++) {
            byte[] needle = args[a].getBytes(StandardCharsets.UTF_8);
            pw.println("### needle: " + args[a]);
            Address cur = mem.getMinAddress();
            int found = 0;
            while (cur != null && found < 20) {
                Address hit = mem.findBytes(cur, needle, null, true, monitor);
                if (hit == null) break;
                found++;
                pw.println("  string at " + hit);
                ReferenceIterator refs = rm.getReferencesTo(hit);
                boolean any = false;
                while (refs.hasNext()) {
                    any = true;
                    Reference r = refs.next();
                    Function f = fm.getFunctionContaining(r.getFromAddress());
                    pw.println("    ref from " + r.getFromAddress() + " type=" + r.getReferenceType() + " func=" + (f == null ? "?" : f.getName(true) + " @ " + f.getEntryPoint()));
                    if (f != null) funcs.add(f.getEntryPoint());
                }
                if (!any) pw.println("    (no direct refs; maybe pointer table)");
                cur = hit.add(1);
            }
        }
        for (Address fa : funcs) {
            Function f = fm.getFunctionAt(fa);
            if (f == null) continue;
            pw.println("\n===== FUNCTION " + f.getEntryPoint() + " " + f.getName(true) + " =====");
            try {
                DecompileResults res = di.decompileFunction(f, 120, monitor);
                if (res != null && res.decompileCompleted()) pw.println(res.getDecompiledFunction().getC());
                else pw.println("// decompile failed");
            } catch (Exception e) {
                pw.println("// exception " + e);
            }
        }
        pw.close();
        di.dispose();
        println("Wrote " + outPath);
    }
}
