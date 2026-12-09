// Run by rt new before the import's auto-analysis (-preScript): every analyzer option that limits a decompiler call
// in seconds (Decompiler Switch Analysis among them) gets a generous limit. Under load a big function's switch
// recovery otherwise times out, the cases stay undisassembled and later analyzers take them for data - a database
// that depends on how busy the machine was during the import. Args: [seconds] (default 600).
// @category RETools
import ghidra.app.script.GhidraScript;
import java.util.Map;

public class RtAnalysisOptions extends GhidraScript {
  @Override
  public void run() throws Exception {
    String[] args = getScriptArgs();
    String secs = args.length > 0 ? args[0] : "600";
    Map<String, String> opts = getCurrentAnalysisOptionsAndValues(currentProgram);
    int n = 0;
    for (Map.Entry<String, String> e : opts.entrySet()) {
      String k = e.getKey();
      if (k.endsWith("Timeout (sec)") && k.toLowerCase().contains("decompiler")) {
        setAnalysisOption(currentProgram, k, secs);
        println("RtAnalysisOptions: " + k + " " + e.getValue() + " -> " + secs);
        n++;
      }
    }
    if (n == 0) println("RtAnalysisOptions: no decompiler timeout option found");
  }
}
