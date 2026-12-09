// Decompiles original functions and their C++ replacements from a built exe with the same decompiler, for
// decomp_diff.py. Runs headless with -readOnly on a COPY of the project's database (nothing is saved):
//   <job.json> <out.json>
// job: {"blocks":[{"name","va","file","offset","size"}], "pairs":[{"orig":"0x..","target":"0x.."}]}
// The built exe's new sections are added as memory blocks (read-only, so the pointer slots of the header's
// adapters fold to constants), the replacement entry (rt_r_ slot value) is disassembled, a naked hook is seen
// through to its impl, and the impl gets the original's prototype (__cdecl behind a hook). A naked adapter
// (Name_call: one CALL/JMP [slot] whose value is an original function) gets the __cdecl form of that function's
// prototype and the name rtcall_<address>. Output per side: C lines as tokens (text, class, pcode op, high
// variable, parent class), the function's high pcode ops and high variables.
// @category RETools
import com.google.gson.*;
import com.google.gson.stream.JsonWriter;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class RtDecompare extends GhidraScript {
  private final List<MemoryBlock> added = new ArrayList<>();
  private final Map<Address, String> kinds = new HashMap<>();   // own function -> hook/impl/adapter/helper
  private final Map<Address, Address> adapterOf = new HashMap<>();
  private final Set<Address> calleesSeen = new TreeSet<>();

  private Address addr(String s) { return toAddr(Long.decode(s)); }

  private boolean own(Address a) {
    for (MemoryBlock b : added) if (b.contains(a)) return true;
    return false;
  }

  private Function ensureFunction(Address a) throws Exception {
    Function f = getFunctionAt(a);
    if (f != null) return f;
    if (getInstructionAt(a) == null) disassemble(a);
    f = createFunction(a, null);
    if (f == null) throw new Exception("cannot create a function at " + a);
    recoverSwitches(f);
    return f;
  }

  private DecompInterface switchDi;

  /** -noanalysis leaves jump tables unread and the body cut at the indirect jump: the decompiler recovers the
   * tables, DecompilerSwitchAnalysisCmd disassembles the cases and fixes the body; repeated for nested ones. */
  private void recoverSwitches(Function f) throws Exception {
    if (switchDi == null) {
      switchDi = new DecompInterface();
      switchDi.setOptions(new DecompileOptions());
      switchDi.toggleCCode(false);
      switchDi.toggleSyntaxTree(true);
      switchDi.setSimplificationStyle("decompile");
      if (!switchDi.openProgram(currentProgram)) throw new Exception("decompiler: " + switchDi.getLastMessage());
    }
    for (int k = 0; k < 8; k++) {
      long before = f.getBody().getNumAddresses();
      DecompileResults r = switchDi.decompileFunction(f, 120, monitor);
      if (!r.decompileCompleted() || r.getHighFunction() == null || r.getHighFunction().getJumpTables().length == 0) return;
      new ghidra.app.cmd.function.DecompilerSwitchAnalysisCmd(r).applyTo(currentProgram, monitor);
      if (f.getBody().getNumAddresses() == before) return;
    }
  }

  private List<Instruction> insns(Function f) {
    List<Instruction> r = new ArrayList<>();
    for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) r.add(i);
    return r;
  }

  /** CALL/JMP [abs] slot of an instruction, or null. */
  private Address slotOf(Instruction i) throws Exception {
    byte[] b = i.getBytes();
    if (b.length == 6 && (b[0] & 0xff) == 0xff && ((b[1] & 0xff) == 0x15 || (b[1] & 0xff) == 0x25))
      return toAddr(((b[2] & 0xffL) | (b[3] & 0xffL) << 8 | (b[4] & 0xffL) << 16 | (b[5] & 0xffL) << 24));
    return null;
  }

  private Address directCall(Instruction i) {
    if (!i.getFlowType().isCall()) return null;
    Address[] fl = i.getFlows();
    return fl.length == 1 ? fl[0] : null;
  }

  /** The original function a naked adapter calls, or null. */
  private Function adapterTarget(Function f) throws Exception {
    List<Instruction> is = insns(f);
    if (is.size() > 40) return null;
    Function target = null;
    int transfers = 0;
    for (Instruction i : is) {
      if (i.getFlowType().isCall() || (i.getFlowType().isJump() && i.getFlowType().isComputed())) {
        transfers++;
        Address slot = slotOf(i);
        if (slot == null) return null;
        Address to = toAddr(getInt(slot) & 0xffffffffL);
        Function t = getFunctionAt(to);
        if (t == null || own(to)) return null;
        target = t;
      }
    }
    return transfers == 1 ? target : null;
  }

  /** The impl a naked hook calls (one direct call into own code, no memory outside the stack), or null. */
  private Address hookImpl(Function f) {
    List<Instruction> is = insns(f);
    if (is.size() > 60) return null;
    Address impl = null;
    for (Instruction i : is) {
      if (i.getFlowType().isCall()) {
        Address to = directCall(i);
        if (to == null || !own(to) || impl != null) return null;
        impl = to;
        continue;
      }
      for (Reference r : i.getReferencesFrom())
        if (r.isMemoryReference() && !r.getReferenceType().isFlow()) return null;
    }
    return impl;
  }

  private FunctionDefinitionDataType cdeclOf(Function orig) throws Exception {
    FunctionDefinitionDataType d = new FunctionDefinitionDataType(orig.getSignature());
    d.setCallingConvention("__cdecl");
    return d;
  }

  private void apply(Function f, FunctionSignature sig) throws Exception {
    ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(f.getEntryPoint(), sig, SourceType.USER_DEFINED);
    if (!cmd.applyTo(currentProgram, monitor)) throw new Exception("signature at " + f.getEntryPoint() + ": " + cmd.getStatusMsg());
  }

  /** Every own function the impl reaches by direct calls: adapters get prototypes, helpers names. */
  private void scanCallees(Function f, Set<Address> seen) throws Exception {
    if (!seen.add(f.getEntryPoint())) return;
    for (Instruction i : insns(f)) {
      Address to = directCall(i);
      if (to == null || !own(to) || seen.contains(to)) continue;
      Function g = ensureFunction(to);
      if (kinds.containsKey(to)) continue;
      Function t = adapterTarget(g);
      if (t != null) {
        kinds.put(to, "adapter");
        adapterOf.put(to, t.getEntryPoint());
        g.setName(String.format("rtcall_%08x", t.getEntryPoint().getOffset()), SourceType.USER_DEFINED);
        apply(g, cdeclOf(t));
        // a callee the database injects (the CRT's _ftol2_sse -> TRUNC) is injected behind its adapter too
        if (t.getCallFixup() != null) g.setCallFixup(t.getCallFixup());
        seen.add(to);
      } else {
        kinds.put(to, "helper");
        g.setName(String.format("rtown_%08x", to.getOffset()), SourceType.USER_DEFINED);
        scanCallees(g, seen);
      }
    }
  }

  private JsonObject vn(Varnode v, Map<PcodeOp, Integer> ops, Map<HighVariable, Integer> highs) {
    JsonObject o = new JsonObject();
    o.addProperty("s", v.getSize());
    if (v.isConstant()) o.addProperty("c", v.getOffset());
    else if (v.isAddress()) o.addProperty("a", v.getOffset());
    else if (v.isRegister()) {
      ghidra.program.model.lang.Register r = currentProgram.getRegister(v.getAddress(), v.getSize());
      o.addProperty("r", r != null ? r.getName() : v.getAddress().toString());
    }
    PcodeOp d = v.getDef();
    if (d != null && ops.containsKey(d)) o.addProperty("def", ops.get(d));
    HighVariable h = v.getHigh();
    if (h != null) o.addProperty("h", high(h, highs));
    return o;
  }

  private int high(HighVariable h, Map<HighVariable, Integer> highs) {
    Integer k = highs.get(h);
    if (k == null) { k = highs.size(); highs.put(h, k); }
    return k;
  }

  private JsonObject decompile(DecompInterface di, Function f) {
    JsonObject o = new JsonObject();
    o.addProperty("addr", f.getEntryPoint().getOffset());
    o.addProperty("name", f.getName(true));
    DecompileResults r = di.decompileFunction(f, 120, monitor);
    if (!r.decompileCompleted() || r.getHighFunction() == null) {
      o.addProperty("error", String.valueOf(r.getErrorMessage()));
      return o;
    }
    o.addProperty("c", r.getDecompiledFunction().getC());
    HighFunction hf = r.getHighFunction();
    Map<PcodeOp, Integer> ops = new LinkedHashMap<>();
    Iterator<PcodeOpAST> it = hf.getPcodeOps();
    while (it.hasNext()) { PcodeOp p = it.next(); ops.put(p, ops.size()); }
    Map<HighVariable, Integer> highs = new LinkedHashMap<>();
    JsonArray jops = new JsonArray();
    for (PcodeOp p : ops.keySet()) {
      if (p.getOpcode() == PcodeOp.CALL) {
        Address t = p.getInput(0).getAddress();
        calleesSeen.add(adapterOf.getOrDefault(t, t));
      }
      JsonObject jo = new JsonObject();
      jo.addProperty("m", p.getMnemonic());
      jo.addProperty("at", p.getSeqnum().getTarget().getOffset());
      if (p.getOutput() != null) jo.add("out", vn(p.getOutput(), ops, highs));
      JsonArray in = new JsonArray();
      for (Varnode v : p.getInputs()) in.add(vn(v, ops, highs));
      jo.add("in", in);
      jops.add(jo);
    }
    o.add("ops", jops);
    JsonArray lines = new JsonArray();
    for (ClangLine line : DecompilerUtils.toLines(r.getCCodeMarkup())) {
      JsonObject jl = new JsonObject();
      jl.addProperty("i", line.getIndent());
      JsonArray toks = new JsonArray();
      for (ClangToken t : line.getAllTokens()) {
        String text = t.getText();
        if (text == null || text.isBlank()) continue;
        JsonArray jt = new JsonArray();
        jt.add(text);
        jt.add(t.getClass().getSimpleName());
        PcodeOp p = t.getPcodeOp();
        jt.add(p != null && ops.containsKey(p) ? ops.get(p) : -1);
        HighVariable h = t instanceof ClangVariableToken ? ((ClangVariableToken) t).getHighVariable() : null;
        jt.add(h != null ? high(h, highs) : -1);
        jt.add(t.Parent() != null ? t.Parent().getClass().getSimpleName() : "");
        toks.add(jt);
      }
      jl.add("t", toks);
      lines.add(jl);
    }
    o.add("lines", lines);
    JsonArray jh = new JsonArray();
    for (HighVariable h : highs.keySet()) {
      JsonObject x = new JsonObject();
      x.addProperty("k", h.getClass().getSimpleName());
      x.addProperty("name", String.valueOf(h.getName()));
      x.addProperty("s", h.getSize());
      if (h instanceof HighParam) x.addProperty("slot", ((HighParam) h).getSlot());
      if (h instanceof HighGlobal && h.getRepresentative() != null) x.addProperty("a", h.getRepresentative().getOffset());
      jh.add(x);
    }
    o.add("highs", jh);
    return o;
  }

  @Override
  public void run() throws Exception {
    String[] args = getScriptArgs();
    JsonObject job = JsonParser.parseString(Files.readString(Paths.get(args[0]), StandardCharsets.UTF_8)).getAsJsonObject();
    Memory mem = currentProgram.getMemory();
    for (JsonElement e : job.getAsJsonArray("blocks")) {
      JsonObject b = e.getAsJsonObject();
      Address at = toAddr(b.get("va").getAsLong());
      long size = b.get("size").getAsLong();
      if (mem.intersects(at, at.add(size - 1))) throw new Exception("block " + b.get("name") + " overlaps the database at " + at);
      byte[] data = new byte[(int) size];
      try (RandomAccessFile raf = new RandomAccessFile(b.get("file").getAsString(), "r")) {
        raf.seek(b.get("offset").getAsLong());
        raf.readFully(data, 0, (int) Math.min(size, Math.max(0, raf.length() - b.get("offset").getAsLong())));
      }
      MemoryBlock mb = mem.createInitializedBlock(b.get("name").getAsString(), at, new ByteArrayInputStream(data), size, monitor, false);
      mb.setRead(true); mb.setWrite(false); mb.setExecute(true);
      added.add(mb);
    }
    // all prototypes first: a pair's impl may call another pair's adapter or helper
    List<Function[]> pairs = new ArrayList<>();
    JsonArray errors = new JsonArray();
    for (JsonElement e : job.getAsJsonArray("pairs")) {
      JsonObject p = e.getAsJsonObject();
      String key = p.get("orig").getAsString();
      try {
        Function orig = getFunctionAt(addr(key));
        if (orig == null) throw new Exception("no function in the database at " + key);
        Address target = addr(p.get("target").getAsString());
        if (!own(target)) throw new Exception("entry target " + target + " is not in a new block");
        Function t = ensureFunction(target);
        Address impl = hookImpl(t);
        Function f;
        if (impl != null) {
          kinds.put(target, "hook");
          f = ensureFunction(impl);
          apply(f, cdeclOf(orig));
        } else {
          f = t;
          apply(f, orig.getSignature());
        }
        kinds.put(f.getEntryPoint(), "impl");
        f.setName(String.format("rtimpl_%08x", orig.getEntryPoint().getOffset()), SourceType.USER_DEFINED);
        pairs.add(new Function[] {orig, f, t});
      } catch (Exception ex) {
        JsonObject x = new JsonObject();
        x.addProperty("orig", key);
        x.addProperty("error", ex.getMessage());
        errors.add(x);
      }
    }
    Set<Address> seen = new HashSet<>();
    for (Function[] p : pairs) scanCallees(p[1], seen);

    DecompInterface di = new DecompInterface();
    DecompileOptions opt = new DecompileOptions();
    di.setOptions(opt);
    di.toggleCCode(true);
    di.toggleSyntaxTree(true);
    di.setSimplificationStyle("decompile");
    if (!di.openProgram(currentProgram)) throw new Exception("decompiler: " + di.getLastMessage());
    Gson gson = new Gson();
    try (JsonWriter w = new JsonWriter(Files.newBufferedWriter(Paths.get(args[1]), StandardCharsets.UTF_8))) {
      w.beginObject();
      w.name("errors"); gson.toJson(errors, w);
      w.name("adapters"); w.beginObject();
      for (Map.Entry<Address, Address> a : adapterOf.entrySet()) w.name(String.valueOf(a.getKey().getOffset())).value(a.getValue().getOffset());
      w.endObject();
      w.name("own"); w.beginObject();
      for (Map.Entry<Address, String> k : kinds.entrySet()) w.name(String.valueOf(k.getKey().getOffset())).value(k.getValue());
      w.endObject();
      // a replacement's impl or hook called from replacement code is the original function
      w.name("impls"); w.beginObject();
      for (Function[] p : pairs) {
        w.name(String.valueOf(p[1].getEntryPoint().getOffset())).value(p[0].getEntryPoint().getOffset());
        w.name(String.valueOf(p[2].getEntryPoint().getOffset())).value(p[0].getEntryPoint().getOffset());
      }
      w.endObject();
      w.name("pairs"); w.beginArray();
      int n = 0;
      for (Function[] p : pairs) {
        JsonObject o = new JsonObject();
        o.addProperty("orig_addr", p[0].getEntryPoint().getOffset());
        o.addProperty("entry", p[2].getEntryPoint().getOffset());
        o.add("orig", decompile(di, p[0]));
        o.add("repl", decompile(di, p[1]));
        gson.toJson(o, w);
        if (++n % 20 == 0) println("RtDecompare: " + n + " / " + pairs.size());
      }
      w.endArray();
      // original callees: name and own direct callees (a replacement may inline an original wrapper)
      w.name("callees"); w.beginObject();
      for (Address a : calleesSeen) {
        Function f = getFunctionAt(a);
        if (f == null || own(a)) continue;
        w.name(String.valueOf(a.getOffset())).beginObject();
        w.name("name").value(f.getName(true));
        w.name("calls").beginArray();
        for (Function c : f.getCalledFunctions(monitor)) w.value(c.getEntryPoint().getOffset());
        w.endArray();
        w.endObject();
      }
      w.endObject();
      w.endObject();
    } finally { di.dispose(); if (switchDi != null) switchDi.dispose(); }
    println("RtDecompare: " + pairs.size() + " pairs, " + errors.size() + " errors -> " + args[1]);
  }
}
