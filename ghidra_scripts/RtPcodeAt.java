// The p-code of the instructions in [from, to]: the function containing `from` decompiled with a simplification style
// (firstpass: the raw p-code with the stack as offsets from the entry stack pointer; normalize; decompile: what the
// C comes from). For a look at why the decompiler writes what it writes.
// Run: rt script ghidra_scripts/RtPcodeAt.java <from hex> <to hex> [firstpass | normalize | decompile]   (bridge stopped)
// @category RETools
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.*;
import java.util.Iterator;

public class RtPcodeAt extends GhidraScript {
  @Override
  public void run() throws Exception {
    String[] a = getScriptArgs();
    if (a.length < 2) { println("RESULT usage: <from hex> <to hex> [firstpass | normalize | decompile]"); return; }
    Address from = toAddr(Long.parseUnsignedLong(a[0].replace("0x", ""), 16));
    Address to = toAddr(Long.parseUnsignedLong(a[1].replace("0x", ""), 16));
    Function f = getFunctionContaining(from);
    if (f == null) { println("RESULT none: no function contains " + from); return; }
    DecompInterface di = new DecompInterface();
    di.toggleSyntaxTree(true);
    di.setSimplificationStyle(a.length > 2 ? a[2] : "firstpass");
    di.openProgram(currentProgram);
    try {
      DecompileResults r = di.decompileFunction(f, 60, monitor);
      HighFunction hf = r.getHighFunction();
      if (hf == null) { println("RESULT none: " + r.getErrorMessage()); return; }
      println("FUNCTION " + f.getName(true) + " @ " + f.getEntryPoint());
      for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext(); ) {
        PcodeOpAST op = it.next();
        Address t = op.getSeqnum().getTarget();
        if (t.compareTo(from) >= 0 && t.compareTo(to) <= 0) println("OP " + t + " " + op);
      }
    } finally {
      di.dispose();
    }
  }
}
