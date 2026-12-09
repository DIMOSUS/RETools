// Decompiles every function into <out>/<namespace path>/<address>_<name>.c and writes <out>/functions.tsv
// (address, size, namespace, name, file). For reading and grepping only - this C does not compile.
// Run: rt script ghidra_scripts/RtExportDecomp.java <out dir>   (bridge stopped)
// @category RETools
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Namespace;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

public class RtExportDecomp extends GhidraScript {
  @Override
  public void run() throws Exception {
    Path out = Paths.get(getScriptArgs()[0]);
    Files.createDirectories(out);
    DecompInterface di = new DecompInterface();
    DecompileOptions opt = new DecompileOptions();
    di.setOptions(opt);
    di.toggleCCode(true);
    di.toggleSyntaxTree(false);
    di.setSimplificationStyle("decompile");
    if (!di.openProgram(currentProgram)) throw new Exception("decompiler: " + di.getLastMessage());
    int n = 0, fail = 0;
    try (PrintWriter idx = new PrintWriter(Files.newBufferedWriter(out.resolve("functions.tsv"), StandardCharsets.UTF_8))) {
      idx.println("address\tsize\tnamespace\tname\tfile");
      FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
      while (it.hasNext() && !monitor.isCancelled()) {
        Function f = it.next();
        if (f.isThunk() || f.isExternal()) continue;
        Namespace ns = f.getParentNamespace();
        String nsPath = ns.isGlobal() ? "_global" : ns.getName(true).replace("::", "/");
        String safe = f.getName().replaceAll("[^A-Za-z0-9_~.$-]", "_");
        if (safe.length() > 80) safe = safe.substring(0, 80);
        String rel = nsPath.replaceAll("[<>:\"|?*]", "_") + "/" + f.getEntryPoint() + "_" + safe + ".c";
        Path file = out.resolve(rel);
        Files.createDirectories(file.getParent());
        DecompileResults r = di.decompileFunction(f, 60, monitor);
        String code = r.decompileCompleted() ? r.getDecompiledFunction().getC() : "/* decompilation failed: " + r.getErrorMessage() + " */\n";
        if (!r.decompileCompleted()) fail++;
        Files.writeString(file, "// " + f.getEntryPoint() + "  " + f.getName(true) + "  (" + f.getBody().getNumAddresses() + " bytes)\n" + code,
            StandardCharsets.UTF_8);
        idx.println(f.getEntryPoint() + "\t" + f.getBody().getNumAddresses() + "\t" + (ns.isGlobal() ? "" : ns.getName(true)) + "\t" + f.getName() + "\t" + rel);
        if (++n % 500 == 0) println("decompiled " + n);
      }
    } finally { di.dispose(); }
    println("RtExportDecomp: " + n + " functions, " + fail + " failed -> " + out);
  }
}
