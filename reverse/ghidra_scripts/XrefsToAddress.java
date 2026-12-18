// Ghidra script: list references to given addresses and decompile containing functions.
// Usage: -postScript XrefsToAddress.java <outFile> <hexAddr> [hexAddr...]
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;

public class XrefsToAddress extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) { println("usage: XrefsToAddress <out> <hex> [...]"); return; }
        PrintWriter pw = new PrintWriter(new OutputStreamWriter(new FileOutputStream(args[0]), StandardCharsets.UTF_8), true);
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        DecompInterface di = new DecompInterface();
        di.toggleCCode(true);
        di.openProgram(currentProgram);
        Set<Address> funcs = new LinkedHashSet<>();
        for (int i = 1; i < args.length; i++) {
            Address a = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseLong(args[i].replace("0x", ""), 16));
            pw.println("### target " + a + " (" + args[i] + ")");
            ReferenceIterator it = rm.getReferencesTo(a);
            boolean any = false;
            while (it.hasNext()) {
                any = true;
                Reference r = it.next();
                Function f = fm.getFunctionContaining(r.getFromAddress());
                pw.println("  ref from " + r.getFromAddress() + " type=" + r.getReferenceType() + " func=" + (f == null ? "?" : f.getName(true) + " @ " + f.getEntryPoint()));
                if (f != null) funcs.add(f.getEntryPoint());
            }
            if (!any) pw.println("  (no refs)");
        }
        for (Address fa : funcs) {
            Function f = fm.getFunctionAt(fa);
            if (f == null) continue;
            pw.println("\n===== FUNCTION " + f.getEntryPoint() + " " + f.getName(true) + " =====");
            try {
                DecompileResults res = di.decompileFunction(f, 90, monitor);
                if (res != null && res.decompileCompleted()) pw.println(res.getDecompiledFunction().getC());
                else pw.println("// decompile failed");
            } catch (Exception e) { pw.println("// exception " + e); }
        }
        pw.close();
        di.dispose();
        println("wrote " + args[0]);
    }
}
