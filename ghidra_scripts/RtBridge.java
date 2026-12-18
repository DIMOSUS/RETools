// RETools bridge: keeps one program of a Ghidra project open and answers JSON requests on 127.0.0.1.
// Started by rt.py (never by hand):
//   analyzeHeadless <projDir> <projName> -process <program> -noanalysis -scriptPath <this dir>
//                   -postScript RtBridge.java <stateFile> <journalCsv|->
// Protocol: one JSON object per line in, one per line out.
//   request  {"token": "...", "op": "decomp", "args": {...}}
//   response {"ok": true, "result": ..., "rev": n} | {"ok": false, "error": "..."}
//   rev: the database's modification number after the operation; {"op": "revision"} -> {rev, instance, abi_rev}
//   without waiting for a running operation (instance: this start of the bridge, also in the state file); abi_rev:
//   moved with rev but by a comment (every answer carries it too) - the abi and kills answers of one abi_rev are one
// Writes (rename, comment, signature, ...) are applied in their own transaction, saved to the
// project at once and appended to the journal CSV (address,kind,name,comment).
// @category RETools
import com.google.gson.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.lang.PcodeInjectLibrary;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.database.SpecExtension;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighParam;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.DataTypeSymbol;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.program.util.DefinedStringIterator;
import ghidra.util.data.DataTypeParser;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;
import java.util.*;
import java.util.regex.Pattern;

public class RtBridge extends GhidraScript {
  static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
  String token;
  Path journal;
  DecompInterface decomp;
  volatile boolean stop;
  ServerSocket server;
  final Object lock = new Object();
  final Set<Socket> clients = new HashSet<>();
  Path undoLog;          // <project>/undo.jsonl: what each rename/comment changed - "rt undo"
  long started = System.currentTimeMillis();
  String writeId;        // the request a write belongs to (a batch: one id for all its items)
  int writeSeq;
  String instance;       // this start of the bridge (bridge.state.json, "revision", health): another one each start
  // the database's modification number after the last operation (every answer's "rev"): moved by any change - a
  // journalled write or not, undo, undo --force; set under `lock` after each operation, read by "revision" without it
  volatile long rev;
  // moved with rev but by a request whose only writes are comments (WRITES_KEEP_ANSWERS): abi and kills answer the
  // same at one abi_rev (bridge_cache keeps them across such writes)
  volatile long abiRev;
  // this request: its writes, whether every one of them kept regsOf/killsOf (WRITES_KEEP_REGS, a field that left
  // its structure's size) and the abi/kills answers (WRITES_KEEP_ANSWERS); set under `lock`
  int reqWrites;
  boolean reqKeepsRegs, reqKeepsAnswers;
  // writes that change no code, signature, name or calling convention: the register half of abi (regsOf: the
  // instructions, callees, callers' sites, the callees' parameters) and kills (instructions, callees, names) stay -
  // a comment; a field of a structure whose size it leaves (structField: else the caches go - a structure passed by
  // value takes its parameter's storage by its size). The abi answer's stack half reads the decompiler and its types:
  // only a comment keeps the whole answer
  static final Set<String> WRITES_KEEP_REGS = Set.of("comment", "field");
  static final Set<String> WRITES_KEEP_ANSWERS = Set.of("comment");
  // the journals' sha256 as this bridge last saw them (its start, after each operation that changed the database):
  // another one in health - the journals were changed outside the bridge (by hand, another tool, a copy)
  String journalSha;
  static final String[] JOURNAL_SUFFIXES = { "", "_types.h", "_data.csv", "_signatures.csv", "_comments.csv", "_callsites.csv" };

  @Override
  public void run() throws Exception {
    String[] a = getScriptArgs();
    if (a.length < 1) throw new IllegalArgumentException("usage: RtBridge.java <stateFile> [journalCsv|-]");
    Path state = Paths.get(a[0]);
    journal = a.length > 1 && !a[1].equals("-") ? Paths.get(a[1]) : null;
    undoLog = state.toAbsolutePath().getParent().resolve("undo.jsonl");

    // the headless runner opened a transaction for the script; writes use their own, so close it
    end(true);

    byte[] rnd = new byte[24];
    new SecureRandom().nextBytes(rnd);
    token = HexFormat.of().formatHex(rnd);
    byte[] inst = new byte[8];
    new SecureRandom().nextBytes(inst);
    instance = HexFormat.of().formatHex(inst);
    rev = currentProgram.getModificationNumber();
    journalSha = journalsSha();

    decomp = new DecompInterface();
    DecompileOptions opts = new DecompileOptions();
    opts.grabFromProgram(currentProgram);
    decomp.setOptions(opts);
    decomp.toggleCCode(true);
    decomp.toggleSyntaxTree(false);
    decomp.openProgram(currentProgram);

    try (ServerSocket srv = new ServerSocket(0, 16, InetAddress.getLoopbackAddress())) {
      server = srv;
      JsonObject st = new JsonObject();
      st.addProperty("port", server.getLocalPort());
      st.addProperty("token", token);
      st.addProperty("pid", ProcessHandle.current().pid());
      st.addProperty("instance", instance);
      st.addProperty("program", currentProgram.getName());
      // which database this is: rt refuses a bridge whose project was re-attached elsewhere meanwhile
      ghidra.framework.model.ProjectLocator loc = currentProgram.getDomainFile().getProjectLocator();
      st.addProperty("ghidra_dir", loc.getProjectDir().getParentFile().getAbsolutePath()); // getLocation() is "/D:/x/"
      st.addProperty("ghidra_project", loc.getName());
      Path tmp = Paths.get(a[0] + ".tmp");
      Files.writeString(tmp, GSON.toJson(st), StandardCharsets.UTF_8);
      Files.move(tmp, state, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
      println("RtBridge: serving " + currentProgram.getName() + " on port " + server.getLocalPort());
      try {
        // every client gets its own thread (a CLI call does not wait for an MCP server's idle connection);
        // the operations themselves run one at a time under `lock`
        while (!stop) {
          Socket s;
          try {
            s = server.accept();
          }
          catch (IOException e) {
            if (stop) break; // shutdown closed the server socket
            println("RtBridge: accept " + e);
            continue;
          }
          synchronized (clients) { clients.add(s); }
          Thread t = new Thread(() -> {
            try { serve(s); }
            catch (IOException e) { /* client went away */ }
            finally {
              synchronized (clients) { clients.remove(s); }
              try { s.close(); } catch (IOException e) { }
            }
          }, "RtBridge client " + s.getPort());
          t.setDaemon(true);
          t.start();
        }
      }
      finally {
        synchronized (lock) { // let a running operation finish
          synchronized (clients) { for (Socket s : clients) try { s.close(); } catch (IOException e) { } }
        }
        try { Files.deleteIfExists(state); }
        catch (IOException e) { println("RtBridge: can't delete " + state + ": " + e); }
        decomp.dispose();
        if (decompHigh != null) decompHigh.dispose();
        if (abiWorkers != null) abiWorkers.shutdownNow();
        synchronized (abiPool) { for (DecompInterface di : abiPool) di.dispose(); }
        if (archives != null) for (DataTypeManager m : archives) m.close();
        start(); // give the runner the transaction it expects to close
      }
    }
  }

  void serve(Socket s) throws IOException {
    BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
    Writer out = new OutputStreamWriter(s.getOutputStream(), StandardCharsets.UTF_8);
    String line;
    while (!stop && (line = in.readLine()) != null) {
      JsonObject resp = new JsonObject();
      try {
        JsonObject req = JsonParser.parseString(line).getAsJsonObject();
        if (!token.equals(str(req, "token", ""))) throw new SecurityException("bad token");
        String op = str(req, "op", "");
        JsonObject args = req.has("args") ? req.getAsJsonObject("args") : new JsonObject();
        JsonElement r;
        long at;
        if (op.equals("revision")) {  // not behind a running operation: the number after the last one finished
          at = rev;
          JsonObject o = new JsonObject();
          o.addProperty("rev", at);
          o.addProperty("instance", instance);
          o.addProperty("abi_rev", abiRev);
          r = o;
        }
        else synchronized (lock) {
          if (stop) throw new IllegalStateException("the bridge is shutting down");
          writeId = System.currentTimeMillis() + "-" + (++writeSeq);  // the undo group of whatever this request writes
          long was = rev;
          reqWrites = 0;
          reqKeepsRegs = reqKeepsAnswers = true;
          try { r = dispatch(op, args); }
          finally {
            rev = currentProgram.getModificationNumber();
            if (rev != was) journalSha = journalsSha();  // what this bridge wrote (or not) is the journals now
            // the database moved by more than writes known to keep them (undo, a write of another kind, a rollback):
            // the caches go, and abi_rev moves
            if (rev != was && !(reqWrites > 0 && reqKeepsRegs)) { regCache.clear(); killCache.clear(); }
            if (rev != was && !(reqWrites > 0 && reqKeepsAnswers)) abiRev++;
          }
          at = rev;
        }
        resp.addProperty("ok", true);
        resp.add("result", r);
        resp.addProperty("rev", at);  // the database the answer is of (bridge_cache keeps it only for that one)
        resp.addProperty("abi_rev", abiRev);
        if (op.equals("shutdown")) {
          try { server.close(); } catch (IOException e) { } // wakes the accept loop
        }
      }
      catch (Throwable e) {
        resp = new JsonObject();
        resp.addProperty("ok", false);
        resp.addProperty("error", e.getClass().getSimpleName() + ": " + e.getMessage());
      }
      out.write(GSON.toJson(resp));
      out.write("\n");
      out.flush();
    }
  }

  JsonElement dispatch(String op, JsonObject a) throws Exception {
    switch (op) {
      case "ping": return new JsonPrimitive("pong");
      case "info": return info();
      case "resolve": return addrInfo(addr(a, "at"));
      case "functions": return functions(a);
      case "names": return names(a);
      case "strings": return strings(a);
      case "decomp": return decompile(a);
      case "dis": return disassemble(a);
      case "xrefs": return xrefs(a);
      case "callers": return calls(a, true);
      case "callees": return calls(a, false);
      case "bytes": return bytes(a);
      case "search": return searchBytes(a);
      case "data": return data(a);
      case "type": return typeShow(a);
      case "vtable": return vtable(a);
      case "read": return readValues(a);
      case "summary": return summary(a);
      case "insn": return instructions(a);
      case "find": return find(a);
      case "health": return health();
      case "export_c": return exportC(a);
      case "export_asm": return exportAsm(a);
      case "dump_state": return dumpState(a);
      case "funclist": return funcList(a);
      case "blocks": return funcBlocks(a);
      case "externals": return externals(a);
      case "x87": return x87(a);
      case "quality": return quality(a);
      case "containing": return containing(a);
      case "gaps": return gaps(a);
      case "abi": return abi(a);
      case "icalls": return indirectCalls(a);
      case "callsig_group": logging = logArg(a); return writeCallGroup(a);
      case "callsig":
        if (a.has("prototype") || (a.has("clear") && a.get("clear").getAsBoolean())) {
          logging = logArg(a); return writeCallSignature(a);
        }
        return callSignature(a);
      case "deps": return deps(a);
      case "cases":  // apply: labels and jump references - a write
        if (a.has("apply") && a.get("apply").getAsBoolean()) { logging = logArg(a); return write("cases", () -> cases(a)); }
        return cases(a);
      case "undo": return a.has("list") && a.get("list").getAsBoolean() ? undoList() : undo(a);  // its own transaction
      case "field": logging = logArg(a); return write("field", () -> structField(a));
      // writes; "log": false (rt apply replaying journals) keeps them out of the journal; "dry": true - only
      // what would change (rename, comment)
      case "rename": logging = logArg(a); return dry(a) ? rename(a) : write("rename", () -> rename(a));
      case "comment": logging = logArg(a); return dry(a) ? comment(a) : write("comment", () -> comment(a));
      case "signature": logging = logArg(a); return write("signature", () -> signature(a));
      case "settype": logging = logArg(a); return write("settype", () -> setType(a));
      case "declare": logging = logArg(a); return write("declare", () -> declare(a));
      case "typeimport": logging = logArg(a); return write("typeimport", () -> typeImport(a));
      case "mkfunc": logging = logArg(a); return write("mkfunc", () -> makeFunction(a));
      case "vtbltype": logging = logArg(a); return write("vtbltype", () -> vtblType(a));
      case "code": logging = logArg(a); return write("code", () -> code(a));
      case "fixup": logging = logArg(a); return write("fixup", () -> fixup(a));
      case "keepregs": logging = logArg(a); return write("keepregs", () -> keepRegs(a));
      case "kills": return kills(a);
      case "purge_types": return write("purge_types", () -> purgeTypes(a));
      case "merge": logging = logArg(a); return write("merge", () -> merge(a));
      case "flow": logging = logArg(a); return write("flow", () -> flow(a));
      case "dataref": logging = logArg(a); return write("dataref", () -> dataRef(a));
      case "callref": logging = logArg(a); return write("callref", () -> callRef(a));
      case "batch": return batch(a);
      case "save": save(); return new JsonPrimitive("saved");
      case "shutdown": stop = true; return new JsonPrimitive("bye");
      default: throw new IllegalArgumentException("unknown op " + op);
    }
  }

  // ---------- helpers ----------
  static boolean dry(JsonObject a) { return a.has("dry") && a.get("dry").getAsBoolean(); }

  static String str(JsonObject o, String k, String d) {
    return o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsString() : d;
  }
  static int num(JsonObject o, String k, int d) {
    return o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsInt() : d;
  }

  /** limits and lengths: absent = the default, below 1 = an error (not "one anyway", not "all") */
  static int limit(JsonObject o, String k, int d) {
    int v = num(o, k, d);
    if (v < 1) throw new IllegalArgumentException(k + " must be >= 1");
    return v;
  }

  /** "0x401000", "401000", "FUN_00401000", a symbol name or "Class::name". */
  Address addr(JsonObject a, String key) throws Exception {
    String t = str(a, key, null);
    if (t == null) throw new IllegalArgumentException("missing '" + key + "'");
    return parseAddr(t.trim());
  }

  Address parseAddr(String t) throws Exception {
    String hex = t.toLowerCase().startsWith("0x") ? t.substring(2) : t;
    if (hex.matches("[0-9a-fA-F]+")) {
      Address x = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseLong(hex, 16));
      if (x != null) return x;
    }
    List<Symbol> found = new ArrayList<>();
    SymbolTable sy = currentProgram.getSymbolTable();
    if (t.contains("::")) {
      int i = t.lastIndexOf("::");
      Namespace ns = namespace(t.substring(0, i), false);
      if (ns != null) found.addAll(sy.getSymbols(t.substring(i + 2), ns));
    }
    else {
      sy.getSymbols(t).forEachRemaining(found::add);
    }
    if (found.isEmpty()) {
      Address x = currentProgram.getAddressFactory().getAddress(t);
      if (x != null) return x;
      throw new IllegalArgumentException("no address or symbol '" + t + "'");
    }
    if (found.size() > 1) {
      StringBuilder b = new StringBuilder();
      for (Symbol s : found) b.append(' ').append(s.getName(true)).append('@').append(s.getAddress());
      throw new IllegalArgumentException("ambiguous '" + t + "':" + b);
    }
    return found.get(0).getAddress();
  }

  Namespace namespace(String qualified, boolean create) throws Exception {
    SymbolTable st = currentProgram.getSymbolTable();
    Namespace parent = currentProgram.getGlobalNamespace();
    for (String part : qualified.split("::")) {
      Namespace n = st.getNamespace(part, parent);
      if (n == null) {
        if (!create) return null;
        n = st.createNameSpace(parent, part, SourceType.USER_DEFINED);
      }
      parent = n;
    }
    return parent;
  }

  String h(Address x) { return x == null ? null : "0x" + x.toString(false); }

  String nameAt(Address x) {
    Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(x);
    return s == null ? null : s.getName(true);
  }

  JsonObject funcBrief(Function f) {
    JsonObject o = new JsonObject();
    o.addProperty("entry", h(f.getEntryPoint()));
    o.addProperty("name", f.getName(true));
    o.addProperty("size", f.getBody().getNumAddresses());
    return o;
  }

  JsonObject addrInfo(Address x) {
    JsonObject o = new JsonObject();
    o.addProperty("address", h(x));
    o.addProperty("name", nameAt(x));
    Function f = currentProgram.getFunctionManager().getFunctionContaining(x);
    if (f != null) {
      o.add("function", funcBrief(f));
      o.addProperty("offset", x.subtract(f.getEntryPoint()));
      o.addProperty("signature", f.getSignature().getPrototypeString(true));
      o.addProperty("convention", f.getCallingConventionName());
      o.addProperty("stack_purge", f.getStackPurgeSize());
      if (f.hasCustomVariableStorage()) o.add("storage", storageOf(f));
    }
    MemoryBlock b = currentProgram.getMemory().getBlock(x);
    if (b != null) o.addProperty("block", b.getName());
    CodeUnit cu = currentProgram.getListing().getCodeUnitContaining(x);
    if (cu != null) o.addProperty("code_unit", cu.toString());
    for (CommentType ct : CommentType.values()) {
      String c = currentProgram.getListing().getComment(ct, x);
      if (c != null) o.addProperty("comment_" + ct.name().toLowerCase(), c);
    }
    return o;
  }

  Function func(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    Function f = currentProgram.getFunctionManager().getFunctionContaining(x);
    if (f == null) throw new IllegalArgumentException("no function at " + h(x) + " (mkfunc creates one)");
    return f;
  }

  // ---------- reads ----------
  JsonElement info() {
    Program p = currentProgram;
    JsonObject o = new JsonObject();
    o.addProperty("program", p.getName());
    o.addProperty("sha256", p.getExecutableSHA256());
    o.addProperty("md5", p.getExecutableMD5());
    o.addProperty("path", p.getExecutablePath());
    o.addProperty("format", p.getExecutableFormat());
    o.addProperty("language", p.getLanguageID().toString());
    o.addProperty("compiler", p.getCompilerSpec().getCompilerSpecID().toString());
    o.addProperty("image_base", h(p.getImageBase()));
    o.addProperty("functions", p.getFunctionManager().getFunctionCount());
    o.addProperty("symbols", p.getSymbolTable().getNumSymbols());
    o.addProperty("revision", p.getModificationNumber());
    JsonArray blocks = new JsonArray();
    for (MemoryBlock b : p.getMemory().getBlocks()) {
      JsonObject bo = new JsonObject();
      bo.addProperty("name", b.getName());
      bo.addProperty("start", h(b.getStart()));
      bo.addProperty("end", h(b.getEnd()));
      bo.addProperty("perm", (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-"));
      bo.addProperty("initialized", b.isInitialized());
      blocks.add(bo);
    }
    o.add("blocks", blocks);
    return o;
  }

  /** a list op's answer: {items, truncated} - truncated: more matches than the limit let through */
  static JsonObject page(JsonArray items, boolean more) {
    JsonObject o = new JsonObject();
    o.add("items", items);
    o.addProperty("truncated", more);
    return o;
  }

  JsonElement functions(JsonObject a) {
    Pattern re = Pattern.compile(str(a, "regex", ".*"), Pattern.CASE_INSENSITIVE);
    int limit = limit(a, "limit", 200);
    boolean named = a.has("named") && a.get("named").getAsBoolean();
    JsonArray r = new JsonArray();
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (named && f.getSymbol().getSource() == SourceType.DEFAULT) continue;
      if (!re.matcher(f.getName(true)).find()) continue;
      if (r.size() >= limit) return page(r, true);
      r.add(funcBrief(f));
    }
    return page(r, false);
  }

  JsonElement names(JsonObject a) {
    Pattern re = Pattern.compile(str(a, "regex", ".*"), Pattern.CASE_INSENSITIVE);
    int limit = limit(a, "limit", 200);
    boolean user = a.has("user") && a.get("user").getAsBoolean();
    JsonArray r = new JsonArray();
    SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
    while (it.hasNext()) {
      Symbol s = it.next();
      if (s.getSource() == SourceType.DEFAULT) continue;
      if (user && s.getSource() != SourceType.USER_DEFINED) continue;
      SymbolType t = s.getSymbolType();
      if (t != SymbolType.FUNCTION && t != SymbolType.LABEL) continue;
      String n = s.getName(true);
      if (!re.matcher(n).find()) continue;
      if (r.size() >= limit) return page(r, true);
      JsonObject o = new JsonObject();
      o.addProperty("address", h(s.getAddress()));
      o.addProperty("name", n);
      o.addProperty("kind", t == SymbolType.FUNCTION ? "func" : "label");
      o.addProperty("source", s.getSource().toString());
      r.add(o);
    }
    return page(r, false);
  }

  JsonElement strings(JsonObject a) {
    Pattern re = Pattern.compile(str(a, "regex", ".*"), Pattern.CASE_INSENSITIVE);
    int limit = limit(a, "limit", 100);
    boolean refs = !a.has("refs") || a.get("refs").getAsBoolean();
    JsonArray r = new JsonArray();
    for (Data d : DefinedStringIterator.forProgram(currentProgram)) {
      Object v = d.getValue();
      if (v == null) continue;
      String s = v.toString();
      if (!re.matcher(s).find()) continue;
      if (r.size() >= limit) return page(r, true);
      JsonObject o = new JsonObject();
      o.addProperty("address", h(d.getAddress()));
      o.addProperty("string", s);
      if (refs) {
        o.addProperty("refs_truncated", false);
        JsonArray rr = new JsonArray();
        for (Reference ref : getReferencesTo(d.getAddress())) {
          if (rr.size() >= 20) { o.addProperty("refs_truncated", true); break; }
          Function f = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
          rr.add(h(ref.getFromAddress()) + (f != null ? " " + f.getName(true) : ""));
        }
        o.add("refs", rr);
      }
      r.add(o);
    }
    return page(r, false);
  }

  JsonElement decompile(JsonObject a) throws Exception {
    Function f = func(a);
    DecompileResults res = decomp.decompileFunction(f, limit(a, "timeout", 60), TaskMonitor.DUMMY);
    if (!res.decompileCompleted()) throw new RuntimeException("decompiler: " + res.getErrorMessage());
    JsonObject o = funcBrief(f);
    o.addProperty("c", res.getDecompiledFunction().getC().replace("\r\n", "\n"));
    // x87: Ghidra's decompiler often turns its compares (FCOMP + FNSTSW + TEST AH) the wrong way round
    int x87 = 0;
    for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
      String m = i.getMnemonicString();
      if (m.length() > 1 && m.charAt(0) == 'F' && !m.equals("FS")) x87++;
    }
    if (x87 > 0)
      o.addProperty("warning", x87 + " x87 instructions: Ghidra often turns x87 comparisons the wrong way round - check them with dis");
    return o;
  }

  /** {regex, at?, limit?} - instructions whose text (as dis shows it: "CMP EAX,0x20") matches; in a function or all */
  JsonElement instructions(JsonObject a) throws Exception {
    Pattern re = Pattern.compile(str(a, "regex", ""), Pattern.CASE_INSENSITIVE);
    int limit = limit(a, "limit", 100);
    Listing l = currentProgram.getListing();
    InstructionIterator it;
    if (a.has("at") && !a.get("at").isJsonNull()) it = l.getInstructions(func(a).getBody(), true);
    else it = l.getInstructions(true);
    JsonArray r = new JsonArray();
    int scanned = 0;
    while (it.hasNext()) {
      Instruction i = it.next();
      scanned++;
      if (!re.matcher(i.toString()).find()) continue;
      if (r.size() >= limit) {
        JsonObject more = new JsonObject();
        more.addProperty("truncated", "more than " + limit + " (limit)");
        r.add(more);
        break;
      }
      JsonObject o = new JsonObject();
      o.addProperty("address", h(i.getAddress()));
      Function f = currentProgram.getFunctionManager().getFunctionContaining(i.getAddress());
      o.addProperty("function", f != null ? f.getName(true) : "");
      o.addProperty("text", i.toString());
      r.add(o);
    }
    return r;
  }

  /** {regex, limit?} - the findings already in the base: comments, signatures, structure fields and their comments */
  JsonElement find(JsonObject a) throws Exception {
    Pattern re = Pattern.compile(str(a, "regex", ""), Pattern.CASE_INSENSITIVE);
    int limit = limit(a, "limit", 100);
    JsonArray r = new JsonArray();
    Listing l = currentProgram.getListing();
    AddressIterator ai = l.getCommentAddressIterator(currentProgram.getMemory(), true);
    while (ai.hasNext() && r.size() < limit) {
      Address x = ai.next();
      for (CommentType ct : CommentType.values()) {
        String c = l.getComment(ct, x);
        if (c == null || !re.matcher(c).find()) continue;
        JsonObject o = new JsonObject();
        o.addProperty("kind", "comment " + ct.name().toLowerCase());
        o.addProperty("where", h(x) + (nameAt(x) != null ? " " + nameAt(x) : ""));
        o.addProperty("text", c.length() > 300 ? c.substring(0, 300) + "..." : c);
        r.add(o);
      }
    }
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (r.size() >= limit) break;
      if (f.getSignatureSource() == SourceType.DEFAULT) continue;
      String sig = f.getSignature().getPrototypeString(true);
      if (!re.matcher(sig).find()) continue;
      JsonObject o = new JsonObject();
      o.addProperty("kind", "signature");
      o.addProperty("where", h(f.getEntryPoint()) + " " + f.getName(true));
      o.addProperty("text", sig);
      r.add(o);
    }
    Iterator<Composite> ci = currentProgram.getDataTypeManager().getAllComposites();
    while (ci.hasNext() && r.size() < limit) {
      Composite c = ci.next();
      for (DataTypeComponent dc : c.getDefinedComponents()) {
        String t = (dc.getFieldName() != null ? dc.getFieldName() : "") + " " + (dc.getComment() != null ? dc.getComment() : "");
        if (!re.matcher(t).find() && !re.matcher(c.getName()).find()) continue;
        JsonObject o = new JsonObject();
        o.addProperty("kind", "field");
        o.addProperty("where", c.getPathName() + String.format(" +0x%X", dc.getOffset()));
        o.addProperty("text", dc.getDataType().getDisplayName() + " " + t.trim());
        r.add(o);
        if (r.size() >= limit) break;
      }
    }
    if (r.size() >= limit) {
      JsonObject more = new JsonObject();
      more.addProperty("truncated", "limit " + limit + " reached");
      r.add(more);
    }
    return r;
  }

  // ---------- headers, function lists, coverage ----------
  static String cIdent(String s) {
    String r = s.replace("::", "__").replaceAll("[^A-Za-z0-9_]", "_");
    return r.isEmpty() || Character.isDigit(r.charAt(0)) ? "_" + r : r;
  }

  boolean fromArchive(DataType dt) {
    SourceArchive sa = dt.getSourceArchive();
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    return sa != null && !sa.getSourceArchiveID().equals(dtm.getLocalSourceArchive().getSourceArchiveID());
  }

  /** a category of what a loader or an archive put in the base, not the game's own: /PE..., /ELF..., a header
   *  name (/winnt.h, /WinDef.h...) */
  static boolean outsideCategory(DataType dt) {
    String p = dt.getCategoryPath().getPath();
    if (p.matches("^/(PE|DOS|ELF|DWARF|Demangler|MachO)(/.*)?$")) return true;
    for (String seg : p.split("/")) if (seg.toLowerCase().endsWith(".h")) return true;
    return false;
  }

  static DataType baseOf(DataType dt) {
    for (int i = 0; i < 16 && dt != null; i++) {
      if (dt instanceof Pointer ptr) dt = ptr.getDataType();
      else if (dt instanceof Array arr) dt = arr.getDataType();
      else break;
    }
    return dt;
  }

  static boolean exportable(DataType dt) {
    return dt != null && !(dt instanceof BuiltInDataType) && (dt instanceof Composite ||
        dt instanceof ghidra.program.model.data.Enum || dt instanceof TypeDef || dt instanceof FunctionDefinition);
  }

  // the C writer's forward declarations "typedef struct X Y, *PY;": in C++ inside a namespace the elaborated
  // `struct X` finds a global X when there is one (MSVC predeclares ::_GUID) - declared here as `struct X;` first
  static final Pattern FWD = Pattern.compile("^typedef (struct|union) (\\w+) (\\w+)((?:, *\\*+\\w+)*);\\s*$");

  // the names the prelude declares; Ghidra's C writer declares them too (some wrongly for C++: bool, wchar_t, a
  // 16-byte GUID as an 8-byte integer) - its lines for them are dropped
  static final Set<String> PRELUDE = new HashSet<>(Arrays.asList("undefined", "undefined1", "undefined2", "undefined3",
      "undefined4", "undefined5", "undefined6", "undefined7", "undefined8", "byte", "word", "dword", "qword", "uint",
      "ushort", "uchar", "sbyte", "longlong", "ulonglong", "float10", "uint3", "pointer", "pointer32", "addr", "ulong",
      "wchar16", "GUID", "bool", "wchar_t", "char16_t", "char32_t", "ImageBaseOffset32", "string", "TerminatedCString",
      "unicode", "TerminatedUnicode"));
  static final Pattern TYPEDEF_LINE = Pattern.compile("^\\s*typedef\\s+[^;{}()]*?\\b([A-Za-z_]\\w*)\\s*;\\s*$");
  static final Pattern BARE_WORD = Pattern.compile("^\\s*[A-Za-z_]\\w*\\s*$");
  static final Pattern COMPOSITE_START = Pattern.compile("^(struct|union) (.+) \\{$");
  static final Pattern ARRAY_FIELD = Pattern.compile("^(\\s+.*?\\s)(\\**)(\\w+)((?:\\[\\d*\\])+);(.*)$");

  /** "[4]" / "[2][8]" of the array field named so in c, from the base; null - not an array field there */
  static String arrayDims(Composite c, String field) {
    for (DataTypeComponent dc : c.getDefinedComponents()) {
      String f = dc.getFieldName() != null ? dc.getFieldName() : dc.getDefaultFieldName();
      if (f == null || !field.equals(f.replaceAll("\\[.*$", ""))) continue;
      if (!(dc.getDataType() instanceof Array) || dc.getLength() == 0) return null;  // name[]: as the writer has it
      StringBuilder b = new StringBuilder();
      for (DataType t = dc.getDataType(); t instanceof Array arr; t = arr.getDataType())
        b.append('[').append(arr.getNumElements()).append(']');
      return b.toString();
    }
    return null;
  }

  /** {types?: regex over the type's path, archives?: also the loader's and the archives' categories (/PE, winnt.h...),
   *   functions?: regex over the names of the functions named by people/agents ("" - none)}
   *  -> {c: the header text, types: n, functions: n}. A C++ header: everything in `namespace <program>` (no clash
   *  with <windows.h> in the code using it); types as Ghidra's C writer gives them (dependencies first), its lines
   *  for the built-in names replaced by the prelude's; functions as `constexpr uintptr_t Name_addr` +
   *  `using Name_fn = ret (conv *)(args)` - for code that calls or replaces them; the types they use always come. */
  /** the built-in types of a size no C type has (undefined3, float10 - MSVC's long double is 8 bytes): bytes, as a
   *  structure laid out by hand (non-packed) has them. A packed structure gives them the program's alignment and
   *  rounds their size up to it (float10: 16 bytes, an array's stride too) - its fields get `<type>_al<N>`, the
   *  same bytes with alignas(N) (ODD_FIELD); alignas on the plain type would override a pack(1) */
  static final DataType[] ODD = { Undefined3DataType.dataType, Undefined5DataType.dataType, Undefined6DataType.dataType,
      Undefined7DataType.dataType, UnsignedInteger3DataType.dataType, Float10DataType.dataType };
  static final Pattern ODD_FIELD =
      Pattern.compile("^(\\s+)(undefined3|undefined5|undefined6|undefined7|uint3|float10)(\\s+\\w+(?:\\[\\d*\\])*;.*)$");

  static String oddSizes(DataTypeManager dtm) {
    StringBuilder b = new StringBuilder("// sizes no C type has: bytes; _alN - as a packed structure holds them\n");
    for (DataType dt : ODD) {
      b.append("struct ").append(dt.getName()).append(" { uint8_t b[").append(dt.getLength()).append("]; };");
      for (int n = 2; n <= dtm.getDataOrganization().getAlignment(dt); n *= 2)
        b.append(" struct alignas(").append(n).append(") ").append(dt.getName()).append("_al").append(n)
            .append(" { uint8_t b[").append(dt.getLength()).append("]; };");
      b.append('\n');
    }
    return b.toString();
  }

  JsonElement exportC(JsonObject a) throws Exception {
    Pattern tre = Pattern.compile(str(a, "types", ".*"));
    String fsrc = str(a, "functions", ".*");
    Pattern fre = fsrc.isEmpty() ? null : Pattern.compile(fsrc);
    boolean archives = a.has("archives") && a.get("archives").getAsBoolean();
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    LinkedHashSet<DataType> types = new LinkedHashSet<>();
    Map<Function, String> adapterOf = new LinkedHashMap<>();  // functions with register arguments -> their identifier
    Iterator<DataType> it = dtm.getAllDataTypes();
    while (it.hasNext()) {
      DataType dt = it.next();
      if (!exportable(dt) || PRELUDE.contains(dt.getName())) continue;
      if (!archives && (fromArchive(dt) || outsideCategory(dt))) continue;
      if (!tre.matcher(dt.getPathName()).find()) continue;
      types.add(dt);
    }
    // the functions first: the types their prototypes use go into the header whatever the filters say
    List<Function> funcs = new ArrayList<>();
    if (fre != null)
      for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
        if (f.isExternal() || f.getSymbol().getSource() == SourceType.DEFAULT) continue;
        if (!fre.matcher(f.getName(true)).find()) continue;
        funcs.add(f);
        List<DataType> used = new ArrayList<>();
        used.add(f.getReturnType());
        for (Parameter p : f.getParameters()) used.add(p.getDataType());
        for (DataType u : used) {
          DataType bt = baseOf(u);
          if (exportable(bt) && !PRELUDE.contains(bt.getName())) types.add(bt);
        }
      }
    // the globals: their types go into the header too
    String gsrc = str(a, "globals", ".*");
    List<Symbol> globals = gsrc.isEmpty() ? List.of() : headerGlobals(Pattern.compile(gsrc));
    for (Symbol s : globals) {
      DataType gt = globalType(s);
      DataType bt = gt == null ? null : baseOf(gt);
      if (bt != null && exportable(bt) && !PRELUDE.contains(bt.getName())) types.add(bt);
    }
    boolean adapt = !a.has("adapters") || a.get("adapters").getAsBoolean();
    List<DataType> sorted = new ArrayList<>(types);
    sorted.sort(Comparator.comparing(DataType::getPathName));
    StringWriter tw = new StringWriter();
    if (!sorted.isEmpty()) new DataTypeWriter(dtm, tw, true).write(sorted, TaskMonitor.DUMMY);
    // the composites by name: their packing and layout (the writer gives only the C text)
    Map<String, List<Composite>> comps = new HashMap<>();
    for (Iterator<Composite> ci = dtm.getAllComposites(); ci.hasNext(); ) {
      Composite c = ci.next();
      comps.computeIfAbsent(c.getName(), k -> new ArrayList<>()).add(c);
    }
    List<Composite> written = new ArrayList<>();
    String closing = null;  // the line that ends the composite under a #pragma pack
    Composite packed = null;  // inside a packed composite: its odd-size fields get the program's alignment
    Composite cur = null;     // the composite whose fields are being written
    Map<String, Integer> oddAlign = new HashMap<>();
    for (DataType dt : ODD) oddAlign.put(dt.getName(), Math.max(1, dtm.getDataOrganization().getAlignment(dt)));
    StringBuilder tb = new StringBuilder();
    for (String line : tw.toString().replace("\r\n", "\n").split("\n", -1)) {
      java.util.regex.Matcher cm = COMPOSITE_START.matcher(line);
      if (cm.matches()) {
        // non-packed (offsets set by hand): the writer fills every gap with `undefined` fields, so with pack(1) the
        // compiler puts each field where Ghidra has it; an explicit packing value as is; default packing - none
        List<Composite> same = comps.getOrDefault(cm.group(2), List.of());
        Composite c = same.size() == 1 ? same.get(0) : null;
        if (c != null) {
          written.add(c);
          String pack = !c.isPackingEnabled() ? "1" : c.hasExplicitPackingValue() ? "" + c.getExplicitPackingValue() : null;
          if (pack != null) {
            tb.append("#pragma pack(push, ").append(pack).append(")\n");
            closing = "};";
          }
          packed = c.isPackingEnabled() ? c : null;
        }
        cur = c;
      }
      else if (line.equals("};")) {
        packed = null;
        cur = null;
        if (closing != null) {
          tb.append(line).append("\n#pragma pack(pop)\n");
          closing = null;
          continue;
        }
      }
      else if (cur != null) {
        java.util.regex.Matcher am = ARRAY_FIELD.matcher(line);
        if (am.matches()) {
          String dims = arrayDims(cur, am.group(3));
          if (dims != null) line = am.group(1) + am.group(2) + am.group(3) + dims + ";" + am.group(5);
        }
      }
      if (packed != null) {
        java.util.regex.Matcher om = ODD_FIELD.matcher(line);
        if (om.matches()) {
          int al = oddAlign.get(om.group(2));
          if (packed.hasExplicitPackingValue()) al = Math.min(al, packed.getExplicitPackingValue());
          if (al > 1) line = om.group(1) + om.group(2) + "_al" + Integer.highestOneBit(al) + om.group(3);
        }
      }
      java.util.regex.Matcher m = TYPEDEF_LINE.matcher(line);
      if (m.matches() && PRELUDE.contains(m.group(1))) continue;
      if (BARE_WORD.matcher(line).matches()) continue;  // the writer's stray names (a built-in it cannot spell)
      java.util.regex.Matcher fw = FWD.matcher(line);
      if (fw.matches()) {
        String tag = fw.group(2), alias = fw.group(3);
        tb.append(fw.group(1)).append(' ').append(tag).append(";");
        if (!alias.equals(tag)) tb.append(" typedef ").append(tag).append(' ').append(alias).append(';');
        for (String ptr : fw.group(4).split(",")) {
          ptr = ptr.trim();
          if (ptr.isEmpty()) continue;
          tb.append(" typedef ").append(tag).append(' ').append(ptr).append(';');
        }
        tb.append('\n');
        continue;
      }
      tb.append(line).append('\n');
    }
    String ns = cIdent(currentProgram.getName().replaceAll("\\.[^.]*$", "")).toLowerCase();
    StringBuilder sw = new StringBuilder();
    sw.append("// Generated by RETools (rt header) from ").append(identity()).append("\n");
    sw.append("#pragma once\n#include <stddef.h>\n#include <stdint.h>\n\nnamespace ").append(ns).append(" {\n");
    sw.append("// Ghidra's built-in names\n" +
        "typedef unsigned char undefined; typedef unsigned char undefined1; typedef unsigned short undefined2;\n" +
        "typedef unsigned int undefined4; typedef unsigned long long undefined8;\n" +
        oddSizes(dtm) +
        "typedef unsigned char byte; typedef unsigned short word; typedef unsigned int dword; typedef unsigned long long qword;\n" +
        "typedef unsigned int uint; typedef unsigned short ushort; typedef unsigned char uchar; typedef signed char sbyte;\n" +
        "typedef long long longlong; typedef unsigned long long ulonglong;\n" +
        "typedef void *pointer; typedef void *pointer32; typedef void *addr;\n" +
        "typedef unsigned long ulong; typedef unsigned short wchar16; typedef unsigned int ImageBaseOffset32;\n" +
        "typedef char string; typedef char TerminatedCString; typedef wchar16 unicode; typedef wchar16 TerminatedUnicode;\n" +
        "struct GUID { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; };\n");
    if (!sorted.isEmpty()) sw.append("\n// ---- types (").append(sorted.size()).append(")\n").append(tb);
    // the layout as the base has it: a compiler that places something elsewhere stops here, not in the program
    StringBuilder la = new StringBuilder();
    int nla = 0;
    for (Composite c : written) {
      if (c.isNotYetDefined() || c.isZeroLength()) continue;
      String t = c.getName();
      la.append("static_assert(sizeof(").append(t).append(") == ").append(c.getLength()).append(", \"").append(t)
          .append(": size\");\n");
      nla++;
      for (DataTypeComponent dc : c.getDefinedComponents()) {
        if (dc.isBitFieldComponent() || dc.getLength() == 0) continue;
        String f = dc.getFieldName() != null ? dc.getFieldName() : dc.getDefaultFieldName();
        if (f != null) f = f.replaceAll("\\[.*$", "");  // "e_res[4]": the loader's names carry the size
        if (f == null || !f.matches("[A-Za-z_]\\w*")) continue;
        la.append("static_assert(offsetof(").append(t).append(", ").append(f).append(") == ").append(dc.getOffset())
            .append(", \"").append(t).append("::").append(f).append("\");\n");
        nla++;
      }
    }
    if (la.length() > 0) sw.append("\n// ---- layout checks (sizes and offsets from the base)\n").append(la);
    // function types Ghidra makes on the fly for a pointer to a function (_func_long_HWND...): not in the base, so
    // its writer skips them - declared here as C++ function types (`typedef long F(HWND, uint);`, used as F *)
    StringBuilder ft = new StringBuilder();
    Set<String> fdone = new HashSet<>();
    for (Function f : funcs) {
      List<DataType> used = new ArrayList<>();
      used.add(f.getReturnType());
      for (Parameter p : f.getParameters()) used.add(p.getDataType());
      for (DataType u : used) {
        DataType bt = baseOf(u);
        if (!(bt instanceof FunctionDefinition fd) || !fdone.add(fd.getName())) continue;
        if (tb.indexOf(" " + fd.getName() + "(") >= 0 || tb.indexOf("*" + fd.getName() + ")(") >= 0) continue;
        StringBuilder args = new StringBuilder();
        ParameterDefinition[] ps = fd.getArguments();
        for (int i = 0; i < ps.length; i++) {
          if (i > 0) args.append(", ");
          args.append(ps[i].getDataType().getDisplayName());
        }
        if (fd.hasVarArgs()) args.append(ps.length > 0 ? ", ..." : "...");
        if (ps.length == 0 && !fd.hasVarArgs()) args.append("void");
        ft.append("typedef ").append(fd.getReturnType().getDisplayName()).append(' ').append(fd.getName())
            .append('(').append(args).append(");\n");
      }
    }
    if (ft.length() > 0) sw.append("\n// ---- function types used by the functions below\n").append(ft);
    int nf = 0;
    JsonArray fabi = new JsonArray();  // what the text says of each function, as data (rt_header03 reads it)
    if (fre != null) {
      StringBuilder fb = new StringBuilder();
      Set<String> used = new HashSet<>();
      for (Function f : funcs) {
        String id = cIdent(f.getName(true));
        if (!used.add(id)) id = id + "_" + f.getEntryPoint().toString(false);
        String noAdapter = adapt && f.hasCustomVariableStorage() ? adapterProblem(f) : null;
        if (adapt && f.hasCustomVariableStorage() && noAdapter == null) adapterOf.put(f, id);
        String conv = baseConv(f.getCallingConventionName());
        String cc = conv == null || conv.equals("unknown") || conv.equals("default") ? "" : conv + " ";
        JsonObject fo = new JsonObject();
        fo.addProperty("entry", h(f.getEntryPoint()));
        fo.addProperty("id", id);
        fo.addProperty("convention", cc.isEmpty() ? "__cdecl" : conv);  // the one its _fn type is written with
        fo.addProperty("custom", f.hasCustomVariableStorage());
        fabi.add(fo);
        StringBuilder args = new StringBuilder();
        Parameter[] ps = f.getParameters();
        for (int i = 0; i < ps.length; i++) {
          if (i > 0) args.append(", ");
          args.append(ps[i].getDataType().getDisplayName());
        }
        if (f.hasVarArgs()) args.append(ps.length > 0 ? ", ..." : "...");
        if (ps.length == 0 && !f.hasVarArgs()) args.append("void");
        fb.append("// ").append(h(f.getEntryPoint())).append("  ").append(f.getSignature().getPrototypeString(true));
        boolean custom = f.hasCustomVariableStorage();
        if (cc.isEmpty() && !custom) fb.append("  (calling convention unknown to Ghidra: __cdecl assumed)");
        fb.append('\n');
        if (custom) {
          // no C++ calling convention puts arguments in these registers: no pointer type, an adapter has to call it
          List<String> st = new ArrayList<>();
          for (JsonElement e : storageOf(f)) st.add(e.getAsString());
          fb.append("// register arguments (").append(String.join(", ", st))
            .append(", stack purge ").append(f.getStackPurgeSize()).append("): no _fn; ")
            .append(!adapt ? "call it through an adapter" : noAdapter != null ? "no adapters: " + noAdapter
                    : id + "_call / RT_HOOK_" + id + " below (x86)").append("\n");
        }
        fb.append("constexpr uintptr_t ").append(id).append("_addr = ").append(h(f.getEntryPoint())).append(";\n");
        if (!custom)
          fb.append("using ").append(id).append("_fn = ").append(f.getReturnType().getDisplayName()).append(" (")
              .append(cc).append("*)(").append(args).append(");\n");
        nf++;
      }
      sw.append("\n// ---- functions (").append(nf).append("): the address and the pointer type\n").append(fb);
    }
    int ng = 0;
    if (!globals.isEmpty()) {
      StringBuilder gb = new StringBuilder();
      Set<String> gids = new HashSet<>();
      for (Symbol s : globals) {
        String id = cIdent(s.getName(true));
        if (!gids.add(id)) id = id + "_" + s.getAddress().toString(false);
        gb.append(globalLine(s, id, globalType(s)));
        ng++;
      }
      sw.append("\n// ---- globals (").append(ng).append("): references to the game's own data\n").append(gb);
    }
    if (!adapterOf.isEmpty()) {
      sw.append("\n#if defined(_M_IX86)\n// ---- adapters (").append(adapterOf.size())
        .append("): functions with register arguments, called from C++ (_call) or replaced (RT_HOOK_..._hook)\n");
      for (Map.Entry<Function, String> e : adapterOf.entrySet()) sw.append(adapters(e.getKey(), e.getValue()));
      sw.append("#endif  // _M_IX86\n");
    }
    sw.append("}  // namespace ").append(ns).append("\n");
    // names that are no C++ identifiers (demangled templates: CStringT<wchar_t,ATL::...>) - the same identifier
    // wherever they stand; the longest first, so a name inside a longer one is not cut
    Set<String> names = new HashSet<>();
    for (DataType dt : sorted) names.add(dt.getName());
    for (Function f : funcs) {
      List<DataType> used = new ArrayList<>();
      used.add(f.getReturnType());
      for (Parameter p : f.getParameters()) used.add(p.getDataType());
      for (DataType u : used) {
        DataType bt = baseOf(u);
        if (bt != null) names.add(bt.getName());
        if (bt instanceof FunctionDefinition fd)
          for (ParameterDefinition pd : fd.getArguments()) if (baseOf(pd.getDataType()) != null) names.add(baseOf(pd.getDataType()).getName());
      }
    }
    List<String> odd = new ArrayList<>();
    for (String n : names) if (!n.matches("[A-Za-z_]\\w*")) odd.add(n);
    odd.sort(Comparator.comparingInt(String::length).reversed());
    String text = sw.toString();
    for (String n : odd) text = text.replace(n, cIdent(n));
    JsonObject o = new JsonObject();
    o.addProperty("renamed_types", odd.size());
    o.addProperty("c", text);
    o.addProperty("types", sorted.size());
    o.addProperty("layout_checks", nla);
    o.addProperty("functions", nf);
    o.addProperty("globals", ng);
    o.addProperty("adapters", adapterOf.size());
    o.addProperty("namespace", ns);
    o.add("function_abi", fabi);
    // the slots of the exported structures that name a function by address (rt vtbltype's field comment):
    // {struct, field, entry} - the struct's name as the text has it
    JsonArray slots = new JsonArray();
    for (DataType dt : sorted) {
      if (!(dt instanceof Structure st)) continue;
      String sn = odd.contains(st.getName()) ? cIdent(st.getName()) : st.getName();
      for (DataTypeComponent c : st.getDefinedComponents()) {
        String cm = c.getComment();
        if (cm == null || c.getFieldName() == null || !cm.matches("0x[0-9a-f]{8}( .*)?")) continue;
        JsonObject so = new JsonObject();
        so.addProperty("struct", sn);
        so.addProperty("field", c.getFieldName());
        so.addProperty("entry", cm.substring(0, 10));
        slots.add(so);
      }
    }
    o.add("vtable_slots", slots);
    return o;
  }

  /** {} - floating point the prototypes may miss: per function the stack argument slots its x87 instructions read
   *  (offset from the entry ESP: 4 is the first argument; float or double by the operand), and of its direct call
   *  sites how many go on with an x87 instruction that uses ST0 without loading it first (the result left in ST0),
   *  with the size of the first store of it. Only functions with either */
  JsonElement x87(JsonObject a) throws Exception {
    FunctionManager fm = currentProgram.getFunctionManager();
    Listing l = currentProgram.getListing();
    ReferenceManager rm = currentProgram.getReferenceManager();
    Set<String> loads = Set.of("FLD", "FILD", "FLDZ", "FLD1", "FLDPI", "FLDL2E", "FLDL2T", "FLDLG2", "FLDLN2", "FBLD",
        "FLDCW", "FNSTCW", "FSTCW", "FNINIT", "FINIT", "FWAIT", "WAIT", "FNCLEX", "FCLEX", "FLDENV", "FRSTOR", "FNSAVE",
        "FNSTENV", "FFREE", "FDECSTP", "FINCSTP");
    Set<String> writes = Set.of("FST", "FSTP", "FIST", "FISTP", "FISTTP", "FBSTP");
    Set<String> ctl = Set.of("FLDCW", "FNSTCW", "FSTCW", "FWAIT", "WAIT", "FNCLEX", "FCLEX", "FNSTSW", "FSTSW");
    Map<Function, int[]> st0 = new HashMap<>(); // callee -> sites, sites using ST0
    Map<Function, String> st0Size = new HashMap<>();
    JsonObject args = new JsonObject();
    int unref = 0, byDepth = 0;
    JsonArray unrefAt = new JsonArray();
    for (Function f : fm.getFunctions(true)) {
      if (f.isExternal()) continue;
      JsonObject slots = new JsonObject();
      ghidra.app.cmd.function.CallDepthChangeInfo depth = null;
      // an argument slot the function writes or loads as an integer (FILD) is no float argument: MSVC reuses
      // dead argument slots for its own float temporaries
      Set<String> notFloat = new HashSet<>();
      for (Instruction i : l.getInstructions(f.getBody(), true))
        for (Reference r : rm.getReferencesFrom(i.getAddress()))
          if (r instanceof StackReference sr && sr.getStackOffset() >= 4
              && (r.getReferenceType().isWrite() || i.getMnemonicString().toUpperCase().startsWith("FI")))
            notFloat.add("" + sr.getStackOffset());
      for (Instruction i : l.getInstructions(f.getBody(), true)) {
        String mn = i.getMnemonicString().toUpperCase();
        if (mn.startsWith("F") && !writes.contains(mn))
          for (int op = 0; op < i.getNumOperands(); op++) {
            String rep = i.getDefaultOperandRepresentation(op);
            String kind = rep.contains("float ptr") ? "float" : rep.contains("double ptr") ? "double" : null;
            if (kind == null || mn.startsWith("FI")) continue;
            boolean stackRef = false;
            for (Reference r : i.getOperandReferences(op))
              if (r instanceof StackReference sr) {
                stackRef = true;
                if (sr.getStackOffset() >= 4 && !slots.has("" + sr.getStackOffset())) slots.addProperty("" + sr.getStackOffset(), kind);
              }
            if (!stackRef && rep.contains("[ESP")) {
              // no stack reference from the analysis: the offset by the stack depth the instructions show
              if (depth == null) depth = new ghidra.app.cmd.function.CallDepthChangeInfo(f, monitor);
              int d = depth.getSPDepth(i.getAddress());
              java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\[ESP(?: \\+ (0x[0-9a-f]+))?\\]").matcher(rep);
              if (d != Function.INVALID_STACK_DEPTH_CHANGE && m.find()) {
                int off = d + (m.group(1) == null ? 0 : Integer.decode(m.group(1)));
                if (off >= 4 && !slots.has("" + off)) slots.addProperty("" + off, kind);
                byDepth++;
              } else {
                unref++;
                if (unrefAt.size() < 400) unrefAt.add(h(i.getAddress()) + " " + f.getName(true) + " " + i);
              }
            } else if (!stackRef && rep.contains("[EBP + ")) {
              unref++;
              if (unrefAt.size() < 400) unrefAt.add(h(i.getAddress()) + " " + f.getName(true) + " " + i);
            }
          }
        if (i.getFlowType().isCall() && !i.getFlowType().isComputed()) {
          Function g = null;
          for (Reference r : rm.getReferencesFrom(i.getAddress()))
            if (r.getReferenceType().isCall()) g = fm.getFunctionAt(r.getToAddress());
          if (g == null) continue;
          int[] c = st0.computeIfAbsent(g, k -> new int[2]);
          c[0]++;
          // the first instruction after the call that uses the x87 register stack, before any branch or call
          // (the cleanup, integer work and the control word may come first)
          Instruction n = i.getNext();
          for (int k = 0; n != null && k < 16; k++, n = n.getNext()) {
            String m = n.getMnemonicString().toUpperCase();
            if (m.startsWith("F") && !ctl.contains(m)) break;
            if (n.getFlowType().isJump() || n.getFlowType().isCall() || n.getFlowType().isTerminal()) { n = null; break; }
          }
          if (n == null || !n.getMnemonicString().toUpperCase().startsWith("F") || ctl.contains(n.getMnemonicString().toUpperCase())) continue;
          String nm = n.getMnemonicString().toUpperCase();
          if (nm.startsWith("F") && !loads.contains(nm)) {
            c[1]++;
            if (!st0Size.containsKey(g) && writes.contains(nm)) {
              String rep = n.getNumOperands() > 0 ? n.getDefaultOperandRepresentation(0) : "";
              if (rep.contains("float ptr")) st0Size.put(g, "float");
              else if (rep.contains("double ptr")) st0Size.put(g, "double");
            }
          }
        }
      }
      for (String s : notFloat) slots.remove(s);
      if (slots.size() > 0) args.add(h(f.getEntryPoint()), slots);
    }
    JsonArray r = new JsonArray();
    Set<Function> all = new TreeSet<>(Comparator.comparing(Function::getEntryPoint));
    for (Function f : fm.getFunctions(true)) if (args.has(h(f.getEntryPoint())) || (st0.containsKey(f) && st0.get(f)[1] > 0)) all.add(f);
    for (Function f : all) {
      JsonObject o = new JsonObject();
      o.addProperty("entry", h(f.getEntryPoint()));
      o.addProperty("name", f.getName(true));
      o.addProperty("signature", f.getSignature().getPrototypeString(true));
      o.addProperty("source", f.getSignatureSource().toString());
      if (args.has(h(f.getEntryPoint()))) o.add("float_args", args.get(h(f.getEntryPoint())));
      int[] c = st0.getOrDefault(f, new int[2]);
      o.addProperty("sites", c[0]);
      o.addProperty("sites_using_st0", c[1]);
      if (st0Size.containsKey(f)) o.addProperty("st0_stored_as", st0Size.get(f));
      r.add(o);
    }
    JsonObject out = new JsonObject();
    out.add("functions", r);
    // stack operands of x87 instructions the analysis left without a stack reference: slots this op cannot see
    out.addProperty("by_stack_depth", byDepth);
    out.addProperty("unreferenced", unref);
    out.add("unreferenced_examples", unrefAt);
    return out;
  }

  /** {} -> [[entry, extent, first byte, name, flags]...]: every function, for tools outside (coverage). extent: the
   *  body's last address + 1 - entry; flags: t thunk, x external */
  JsonElement funcList(JsonObject a) throws Exception {
    JsonArray r = new JsonArray();
    Memory mem = currentProgram.getMemory();
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (f.isExternal()) continue;
      JsonArray e = new JsonArray();
      Address x = f.getEntryPoint();
      e.add(h(x));
      e.add(f.getBody().getMaxAddress().subtract(x) + 1);
      int b;
      try { b = mem.getByte(x) & 0xFF; } catch (MemoryAccessException ex) { b = -1; }
      e.add(b);
      e.add(f.getName(true));
      e.add(f.isThunk() ? "t" : "");
      r.add(e);
    }
    return r;
  }

  /** the imported functions as the database types them: [{library, name, convention, prototype, stack_bytes,
   *  typed}] - stack_bytes: the stack parameters' size (what a __stdcall one removes); typed: a signature is set
   *  (Ghidra's library types or ours), else the convention is only the default (rt_equiv's boundary) */
  JsonElement externals(JsonObject a) throws Exception {
    JsonArray r = new JsonArray();
    FunctionIterator it = currentProgram.getFunctionManager().getExternalFunctions();
    while (it.hasNext()) {
      Function f = it.next();
      int stack = 0;
      for (Parameter p : f.getParameters())
        if (p.isStackVariable()) stack += Math.max(4, (p.getLength() + 3) & ~3);
      JsonObject o = new JsonObject();
      ExternalLocation loc = f.getExternalLocation();
      o.addProperty("library", loc == null ? "" : loc.getLibraryName());
      o.addProperty("name", f.getName());
      o.addProperty("convention", f.getCallingConventionName());
      o.addProperty("prototype", f.getPrototypeString(false, false));
      o.addProperty("stack_bytes", stack);
      o.addProperty("typed", f.getSignatureSource() != SourceType.DEFAULT);
      r.add(o);
    }
    return r;
  }

  /** {at} -> the basic blocks of the function containing at, by address: {entry, blocks: [[start, end], ...]} (end
   *  past the block's last byte) - what a run's coverage is counted against (rt_equiv) */
  JsonElement funcBlocks(JsonObject a) throws Exception {
    Function f = func(a);
    List<long[]> bs = new ArrayList<>();
    CodeBlockIterator it = new BasicBlockModel(currentProgram).getCodeBlocksContaining(f.getBody(), TaskMonitor.DUMMY);
    while (it.hasNext()) {
      CodeBlock k = it.next();
      bs.add(new long[] {k.getMinAddress().getOffset(), k.getMaxAddress().getOffset() + 1});
    }
    bs.sort((x, y) -> Long.compare(x[0], y[0]));
    JsonArray r = new JsonArray();
    for (long[] k : bs) {
      JsonArray e = new JsonArray();
      e.add(String.format("0x%08x", k[0]));
      e.add(String.format("0x%08x", k[1]));
      r.add(e);
    }
    JsonObject o = new JsonObject();
    o.addProperty("entry", h(f.getEntryPoint()));
    o.add("blocks", r);
    return o;
  }

  /** {addrs: [...]} -> [function entry or null, ...] */
  JsonElement containing(JsonObject a) throws Exception {
    JsonArray r = new JsonArray();
    FunctionManager fm = currentProgram.getFunctionManager();
    for (JsonElement e : a.getAsJsonArray("addrs")) {
      Function f = null;
      try { f = fm.getFunctionContaining(parseAddr(e.getAsString())); } catch (Exception ex) { }
      if (f == null) r.add(JsonNull.INSTANCE); else r.add(h(f.getEntryPoint()));
    }
    return r;
  }

  /** the bridge's state: what it serves, the journal, the undo history */
  JsonElement health() throws IOException {
    JsonObject o = new JsonObject();
    o.addProperty("ghidra", ghidra.framework.Application.getApplicationVersion());
    o.addProperty("java", System.getProperty("java.version"));
    o.addProperty("program", currentProgram.getName());
    o.addProperty("identity", identity());
    o.addProperty("project", currentProgram.getDomainFile().getProjectLocator().getProjectDir().toString());
    o.addProperty("read_only", currentProgram.getDomainFile().isReadOnly());
    o.addProperty("uptime_s", (System.currentTimeMillis() - started) / 1000);
    o.addProperty("instance", instance);
    o.addProperty("revision", currentProgram.getModificationNumber());
    synchronized (clients) { o.addProperty("clients", clients.size()); }
    if (journal != null) {
      o.addProperty("journal", journal.toString());
      o.addProperty("journal_writable", !Files.exists(journal) || Files.isWritable(journal));
      String now = journalsSha();
      boolean outside = journalSha != null && now != null && !journalSha.equals(now);
      o.addProperty("journals_changed_outside", outside);
      if (outside)
        o.addProperty("warning", "the journals changed outside the bridge since it last wrote them (by hand, another "
            + "tool, a copy): the database may not be what they rebuild - rt rebuild-check");
    }
    List<JsonObject> u = readUndo();
    long undone = u.stream().filter(r -> r.has("undone")).count();
    o.addProperty("undo_records", u.size() - undone);
    o.addProperty("undo_log", undoLog != null ? undoLog.toString() : null);
    return o;
  }

  JsonElement disassemble(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    Listing l = currentProgram.getListing();
    int count = num(a, "count", 0);
    if (count < 0) throw new IllegalArgumentException("count must be >= 0 (0: the whole function)");
    StringBuilder b = new StringBuilder();
    Iterable<Instruction> it;
    if (count > 0) {
      List<Instruction> list = new ArrayList<>();
      Instruction i = l.getInstructionContaining(x);
      if (i == null) i = l.getInstructionAfter(x);
      while (i != null && list.size() < count) { list.add(i); i = i.getNext(); }
      it = list;
    }
    else {
      Function f = currentProgram.getFunctionManager().getFunctionContaining(x);
      if (f == null) throw new IllegalArgumentException("no function at " + h(x) + "; pass count");
      it = l.getInstructions(f.getBody(), true);
    }
    for (Instruction i : it) {
      Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(i.getAddress());
      if (s != null && s.getSource() != SourceType.DEFAULT) b.append(s.getName(true)).append(":\n");
      else if (s != null && i.getAddress().equals(x) == false && s.getSymbolType() == SymbolType.LABEL) b.append(s.getName()).append(":\n");
      b.append(String.format("  %s  %-24s %s", h(i.getAddress()), HexFormat.of().formatHex(bytesOf(i)), i.toString()));
      for (Reference ref : i.getReferencesFrom()) {
        if (ref.getReferenceType().isFlow() || ref.getReferenceType().isData()) {
          String n = nameAt(ref.getToAddress());
          if (n != null && !i.toString().contains(n)) { b.append("  ; ").append(n); break; }
        }
      }
      String c = i.getComment(CommentType.EOL);
      if (c != null) b.append("  ; ").append(c.replace('\n', ' '));
      b.append('\n');
    }
    JsonObject o = new JsonObject();
    o.addProperty("text", b.toString());
    return o;
  }

  byte[] bytesOf(Instruction i) {
    try { return i.getBytes(); } catch (MemoryAccessException e) { return new byte[0]; }
  }

  JsonElement xrefs(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    String dir = str(a, "dir", "to");
    if (!dir.equals("to") && !dir.equals("from") && !dir.equals("from_function"))
      throw new IllegalArgumentException("dir: to | from | from_function");
    int limit = limit(a, "limit", 200);
    JsonArray r = new JsonArray();
    if (dir.equals("to")) {
      for (Reference ref : getReferencesTo(x)) {
        if (r.size() >= limit) return page(r, true);
        r.add(refJson(ref.getFromAddress(), ref));
      }
    }
    else {
      // every reference out of the function containing x, or out of the code unit at x
      Function f = currentProgram.getFunctionManager().getFunctionContaining(x);
      AddressSetView body = f != null && dir.equals("from_function") ? f.getBody() : new AddressSet(x);
      ReferenceManager rm = currentProgram.getReferenceManager();
      for (Address from : rm.getReferenceSourceIterator(body, true)) {
        for (Reference ref : rm.getReferencesFrom(from)) {
          if (!ref.getToAddress().isMemoryAddress()) continue; // stack and register operands
          if (r.size() >= limit) return page(r, true);
          r.add(refJson(ref.getToAddress(), ref));
        }
      }
    }
    return page(r, false);
  }

  JsonObject refJson(Address other, Reference ref) {
    JsonObject o = new JsonObject();
    o.addProperty("from", h(ref.getFromAddress()));
    o.addProperty("to", h(ref.getToAddress()));
    o.addProperty("type", ref.getReferenceType().getName());
    Function f = currentProgram.getFunctionManager().getFunctionContaining(other);
    if (f != null) o.addProperty("function", f.getName(true));
    String n = nameAt(other);
    if (n != null) o.addProperty("name", n);
    return o;
  }

  JsonElement calls(JsonObject a, boolean callers) throws Exception {
    Function f = func(a);
    Set<Function> set = callers ? f.getCallingFunctions(TaskMonitor.DUMMY) : f.getCalledFunctions(TaskMonitor.DUMMY);
    List<Function> list = new ArrayList<>(set);
    list.sort(Comparator.comparing(Function::getEntryPoint));
    JsonArray r = new JsonArray();
    for (Function g : list) r.add(funcBrief(g));
    // call sites, so indirect/thunk calls show where they happen
    if (callers) {
      JsonArray sites = new JsonArray();
      for (Reference ref : getReferencesTo(f.getEntryPoint())) {
        if (!ref.getReferenceType().isCall() && !ref.getReferenceType().isJump()) continue;
        sites.add(h(ref.getFromAddress()));
      }
      JsonObject o = new JsonObject();
      o.add("functions", r);
      o.add("sites", sites);
      return o;
    }
    return r;
  }

  JsonElement bytes(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    int n = Math.min(limit(a, "len", 64), 1 << 20);
    byte[] buf = new byte[n];
    int got = currentProgram.getMemory().getBytes(x, buf);
    JsonObject o = new JsonObject();
    o.addProperty("address", h(x));
    o.addProperty("hex", HexFormat.of().formatHex(buf, 0, got));
    return o;
  }

  /** pattern "8B 4C 24 ?? E8" (spaces optional, ?? = any byte). */
  JsonElement searchBytes(JsonObject a) throws Exception {
    String p = str(a, "pattern", "").replaceAll("\\s+", "");
    if (p.length() == 0 || p.length() % 2 != 0) throw new IllegalArgumentException("pattern: hex pairs, ?? for any");
    int n = p.length() / 2;
    byte[] v = new byte[n], m = new byte[n];
    for (int i = 0; i < n; i++) {
      String b = p.substring(2 * i, 2 * i + 2);
      if (b.equals("??")) { v[i] = 0; m[i] = 0; }
      else { v[i] = (byte) Integer.parseInt(b, 16); m[i] = (byte) 0xFF; }
    }
    int limit = limit(a, "limit", 50);
    Memory mem = currentProgram.getMemory();
    JsonArray r = new JsonArray();
    Address cur = a.has("from") ? addr(a, "from") : mem.getMinAddress();
    while (cur != null) {
      Address hit = mem.findBytes(cur, mem.getMaxAddress(), v, m, true, TaskMonitor.DUMMY);
      if (hit == null) break;
      if (r.size() >= limit) return page(r, true);
      JsonObject o = new JsonObject();
      o.addProperty("address", h(hit));
      Function f = currentProgram.getFunctionManager().getFunctionContaining(hit);
      if (f != null) o.addProperty("function", f.getName(true));
      r.add(o);
      cur = hit.next();
    }
    return page(r, false);
  }

  JsonElement data(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    JsonObject o = addrInfo(x);
    Data d = currentProgram.getListing().getDataContaining(x);
    if (d != null) {
      o.addProperty("data_type", d.getDataType().getDisplayName());
      o.addProperty("data_start", h(d.getAddress()));
      o.addProperty("value", d.getDefaultValueRepresentation());
    }
    return o;
  }

  // ---------- writes ----------
  interface Work { JsonElement run() throws Exception; }

  /** false while "rt apply" replays journals: the journal gets only new findings */
  boolean logging = true;

  static boolean logArg(JsonObject a) {
    return !a.has("log") || a.get("log").getAsBoolean();
  }

  boolean inBatch;

  /** {items: [{op, args}, ...], group?} - one save; every item in a transaction of its own, so a failed item leaves
   *  nothing of itself behind (no part of its change, no journal lines, no undo records) and does not stop the rest.
   *  group: the undo id of everything the batch writes (rt apply gives all its batches one, so one undo takes back
   *  the whole apply); otherwise the request's own id.
   *  -> {results: [{ok, result|error}...], undo_id, journal_error?} */
  JsonElement batch(JsonObject a) throws Exception {
    JsonArray items = a.getAsJsonArray("items"), out = new JsonArray();
    String group = str(a, "group", null);
    if (group != null) {
      if (!group.matches("[A-Za-z0-9_.:-]{1,80}")) throw new IllegalArgumentException("group: letters, digits, _.:- (1..80)");
      for (JsonObject r : readUndo())
        if (group.equals(s(r, "undone"))) throw new IllegalArgumentException("group " + group + " is undone already");
      writeId = group;
    }
    inBatch = true;
    try {
      for (JsonElement e : items) {
        JsonObject r = new JsonObject();
        int marks = pending.size(), marku = pendingUndo.size();
        int tx = currentProgram.startTransaction("RtBridge batch item");
        boolean ok = false;
        try {
          JsonObject it = e.getAsJsonObject();
          String op = str(it, "op", "");
          if (BATCH_REFUSED.contains(op)) throw new IllegalArgumentException(op + " in a batch");
          JsonElement res = dispatch(op, it.has("args") ? it.getAsJsonObject("args") : new JsonObject());
          r.addProperty("ok", true);
          r.add("result", res);
          ok = true;
        }
        catch (Exception ex) {
          r = new JsonObject();
          r.addProperty("ok", false);
          r.addProperty("error", ex.getClass().getSimpleName() + ": " + ex.getMessage());
        }
        finally {
          currentProgram.endTransaction(tx, ok);
          if (!ok) {
            pending.subList(marks, pending.size()).clear();
            pendingUndo.subList(marku, pendingUndo.size()).clear();
            flushDecompilers();
          }
        }
        out.add(r);
      }
    }
    finally {
      inBatch = false;
    }
    JsonObject o = new JsonObject();
    o.add("results", out);
    if (!pendingUndo.isEmpty()) o.addProperty("undo_id", writeId);
    saveAndJournal(o);
    return o;
  }

  /** ops with transactions, files or a lifetime of their own */
  static final Set<String> BATCH_REFUSED = Set.of("batch", "shutdown", "undo", "save");

  JsonElement write(String what, Work w) throws Exception {
    reqWrites++;
    if (!WRITES_KEEP_ANSWERS.contains(what)) reqKeepsAnswers = false;
    if (!WRITES_KEEP_REGS.contains(what)) {
      reqKeepsRegs = false;
      regCache.clear();
      killCache.clear();
    }
    if (inBatch) return w.run();
    int tx = currentProgram.startTransaction("RtBridge " + what);
    boolean ok = false;
    JsonElement r;
    try {
      r = w.run();
      ok = true;
    }
    finally {
      currentProgram.endTransaction(tx, ok);
      if (!ok) { pending.clear(); pendingUndo.clear(); }
    }
    JsonObject o = r.isJsonObject() ? r.getAsJsonObject() : new JsonObject();
    if (!r.isJsonObject()) o.add("result", r);
    if (!pendingUndo.isEmpty()) o.addProperty("undo_id", writeId);
    saveAndJournal(o);
    return o;
  }

  void save() throws Exception {
    if (currentProgram.getDomainFile().isReadOnly()) return;
    currentProgram.getDomainFile().save(TaskMonitor.DUMMY);
  }

  /** the database first, then the journal lines of what was saved; a journal failure goes back to the client */
  void saveAndJournal(JsonObject result) throws Exception {
    try {
      save();
    }
    catch (Exception e) {
      pending.clear();
      pendingUndo.clear();
      throw e;
    }
    String err = flushJournal();
    if (err != null) result.addProperty("journal_error", err);
  }

  // Journal files (all appended, UTF-8, LF; rt apply reads each kind back, in this order):
  //   <stem>_types.h          C declarations (declare)
  //   <journal>               address,kind,name,comment  - func | label | comment (pre) | merge (name: parent | data) | flow (name: a case target)
  //                                                        | ref (name: the address an operand holds, comment: its index)
  //   <stem>_data.csv         address,type               - settype
  //   <stem>_signatures.csv   address,function,prototype - signature
  //   <stem>_comments.csv     address,type,text          - eol | post | plate | repeatable comments
  final List<String[]> pending = new ArrayList<>(); // {file, header or null, text}

  /** sha256 over the journals (the names journal and its siblings: label NUL bytes NUL each, a missing one empty);
   *  null without a journal or when one cannot be read */
  String journalsSha() {
    if (journal == null) return null;
    try {
      java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
      for (String suf : JOURNAL_SUFFIXES) {
        Path p = suf.isEmpty() ? journal : journalSibling(suf);
        md.update(p.getFileName().toString().getBytes(StandardCharsets.UTF_8));
        md.update((byte) 0);
        if (Files.exists(p)) md.update(Files.readAllBytes(p));
        md.update((byte) 0);
      }
      return HexFormat.of().formatHex(md.digest());
    }
    catch (Exception e) { return null; }
  }

  Path journalSibling(String suffix) {
    String f = journal.getFileName().toString();
    int dot = f.lastIndexOf('.');
    return journal.resolveSibling((dot > 0 ? f.substring(0, dot) : f) + suffix);
  }

  void journalLine(Path file, String header, String text) {
    if (journal == null || !logging) return;
    pending.add(new String[] { file.toString(), header, text });
  }

  void log(Address x, String kind, String name, String comment) {
    if (journal == null) return;
    if (kind.equals("signature"))
      journalLine(journalSibling("_signatures.csv"), "address,function,prototype", h(x) + "," + csv(name) + "," + csv(comment));
    else if (kind.equals("keepregs"))  // after the function's signature: a signature sets the convention again
      journalLine(journalSibling("_signatures.csv"), "address,function,prototype", h(x) + ",keepregs," + csv(name));
    else
      journalLine(journal, "address,kind,name,comment", h(x) + "," + kind + "," + csv(name) + "," + csv(comment));
  }

  String flushJournal() {
    String err = null;
    List<String> failed = new ArrayList<>(); // file + '\0' + text of the lines not written: undo must not look for them
    for (String[] p : pending) {
      try {
        Path to = Paths.get(p[0]);
        String text = p[2];
        if (!Files.exists(to) || Files.size(to) == 0) {
          if (p[1] != null) text = p[1] + "\n" + text;
          // which program the addresses are of: rt apply refuses a journal of another (--force)
          text = (p[0].endsWith(".h") ? "// " : "# ") + identity() + "\n" + text;
        }
        else {
          try (RandomAccessFile r = new RandomAccessFile(to.toFile(), "r")) {
            r.seek(r.length() - 1);
            if (r.read() != '\n') text = "\n" + text; // the last line had no line end
          }
        }
        Files.writeString(to, text + "\n", StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
      }
      catch (IOException e) {
        err = "journal " + p[0] + ": " + e;
        println("RtBridge: " + err);
        failed.add(p[0] + '\0' + p[2]);
      }
    }
    pending.clear();
    for (JsonObject r : pendingUndo) {
      JsonArray kept = new JsonArray();
      for (JsonElement je : r.getAsJsonArray("journal")) {
        JsonArray l = je.getAsJsonArray();
        if (!failed.remove(l.get(0).getAsString() + '\0' + l.get(1).getAsString())) kept.add(l);
      }
      r.add("journal", kept);
    }
    if (!pendingUndo.isEmpty() && undoLog != null) {
      StringBuilder b = new StringBuilder();
      for (JsonObject r : pendingUndo) b.append(GSON.toJson(r)).append('\n');
      try {
        Files.writeString(undoLog, b.toString(), StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
      }
      catch (IOException e) {
        err = (err == null ? "" : err + "; ") + "undo log " + undoLog + ": " + e;
      }
    }
    pendingUndo.clear();
    return err;
  }

  /** "program <name> sha256 <hash> base <image base>" - the line a journal starts with */
  String identity() {
    String sha = currentProgram.getExecutableSHA256();
    return "program " + currentProgram.getName() + " sha256 " + (sha != null ? sha : "?") + " base " + h(currentProgram.getImageBase());
  }

  static String csv(String s) {
    if (s == null) return "";
    if (s.contains(",") || s.contains("\"") || s.contains("\n")) return "\"" + s.replace("\"", "\"\"") + "\"";
    return s;
  }

  /** {at, name ("Class::method" allowed), kind: auto|func|label, comment?, dry?} */
  JsonElement rename(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    String full = str(a, "name", null);
    if (full == null || full.isBlank()) throw new IllegalArgumentException("missing name");
    String kind = str(a, "kind", "auto");
    FunctionManager fm = currentProgram.getFunctionManager();
    Function f = fm.getFunctionAt(x);
    // what is there now - the undo record, or the answer of a dry run
    boolean asFunc = f != null ? !kind.equals("label") : kind.equals("func");
    Symbol prim = currentProgram.getSymbolTable().getPrimarySymbol(x);
    JsonObject before = new JsonObject();
    before.addProperty("function", f != null);
    if (f != null && asFunc) {
      before.addProperty("name", f.getName(true));
      before.addProperty("source", f.getSymbol().getSource().toString());
    }
    else if (!asFunc && prim != null && prim.getSymbolType() == SymbolType.LABEL && prim.getSource() != SourceType.DEFAULT) {
      before.addProperty("name", prim.getName(true));
      before.addProperty("source", prim.getSource().toString());
    }
    CommentType cct = asFunc ? CommentType.PLATE : CommentType.PRE;
    String comment = str(a, "comment", null);
    if (comment != null && !comment.isEmpty()) before.addProperty("comment", currentProgram.getListing().getComment(cct, x));
    if (dry(a)) {
      JsonObject o = new JsonObject();
      o.addProperty("address", h(x));
      o.addProperty("kind", asFunc ? "func" : "label");
      o.add("before", before);
      JsonObject after = new JsonObject();
      after.addProperty("name", full);
      if (comment != null && !comment.isEmpty()) after.addProperty("comment", comment);
      if (f == null && asFunc) after.addProperty("creates_function", true);
      o.add("after", after);
      o.addProperty("dry", true);
      return o;
    }
    int mark = pending.size();
    Namespace ns = currentProgram.getGlobalNamespace();
    String name = full;
    int i = full.lastIndexOf("::");
    if (i > 0) { ns = namespace(full.substring(0, i), true); name = full.substring(i + 2); }
    if (f == null && kind.equals("func")) {
      if (currentProgram.getListing().getInstructionAt(x) == null) new DisassembleCommand(x, null, true).applyTo(currentProgram);
      CreateFunctionCmd cmd = new CreateFunctionCmd(x);
      if (!cmd.applyTo(currentProgram)) throw new RuntimeException("can't create function: " + cmd.getStatusMsg());
      f = made(x);
    }
    String logged;
    if (f != null && !kind.equals("label")) {
      f.setParentNamespace(ns);
      f.setName(name, SourceType.USER_DEFINED);
      logged = "func";
    }
    else {
      SymbolTable st = currentProgram.getSymbolTable();
      Symbol s = st.getPrimarySymbol(x);
      // a label we (or an import) named earlier is renamed in place; a default LAB_/DAT_ gets a new one
      if (s != null && s.getSymbolType() == SymbolType.LABEL && s.getSource() != SourceType.DEFAULT) {
        s.setNameAndNamespace(name, ns, SourceType.USER_DEFINED);
      }
      else {
        s = st.createLabel(x, name, ns, SourceType.USER_DEFINED);
        s.setPrimary();
      }
      logged = "label";
    }
    // a function's description goes to its plate comment, a label's to the pre-comment
    if (comment != null && !comment.isEmpty())
      currentProgram.getListing().setComment(x, logged.equals("func") ? CommentType.PLATE : CommentType.PRE, comment);
    log(x, logged, full, comment);
    // the plate also goes where "comment --type plate" writes it: rt apply plays names before comments, so only one
    // ordered file keeps the newest of the two (a label's pre-comment shares the names journal already)
    if (logged.equals("func") && comment != null && !comment.isEmpty() && journal != null)
      journalLine(journalSibling("_comments.csv"), "address,type,text", h(x) + ",plate," + csv(comment));
    JsonObject after = new JsonObject();
    after.addProperty("name", logged.equals("func") ? fm.getFunctionAt(x).getName(true) : currentProgram.getSymbolTable().getPrimarySymbol(x).getName(true));
    if (comment != null && !comment.isEmpty()) after.addProperty("comment", comment);
    noteUndo("rename", x, logged, before, after, mark);
    return addrInfo(x);
  }

  /** {at, text, type: pre|eol|post|plate|repeatable, append?, dry?} */
  JsonElement comment(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    CommentType ct = CommentType.valueOf(str(a, "type", "pre").toUpperCase());
    String text = str(a, "text", "");
    Listing l = currentProgram.getListing();
    String old = l.getComment(ct, x);
    if (a.has("append") && a.get("append").getAsBoolean()) {
      if (old != null && !old.isEmpty()) text = old + "\n" + text;
    }
    JsonObject before = new JsonObject(), after = new JsonObject();
    before.addProperty("comment", old);
    after.addProperty("comment", text.isEmpty() ? null : text);
    if (dry(a)) {
      JsonObject o = new JsonObject();
      o.addProperty("address", h(x));
      o.addProperty("type", ct.name().toLowerCase());
      o.add("before", before);
      o.add("after", after);
      o.addProperty("dry", true);
      return o;
    }
    int mark = pending.size();
    l.setComment(x, ct, text.isEmpty() ? null : text);
    if (ct == CommentType.PRE) log(x, "comment", "", text);
    else if (journal != null)
      journalLine(journalSibling("_comments.csv"), "address,type,text", h(x) + "," + ct.name().toLowerCase() + "," + csv(text));
    noteUndo("comment", x, ct.name().toLowerCase(), before, after, mark);
    return addrInfo(x);
  }

  // ---------- undo ----------
  // Every rename and comment leaves a line in <project>/undo.jsonl: {id (the request), op, at, kind, before, after,
  // journal: the lines it wrote}. "rt undo" takes the newest request not undone yet (or the one asked for): checks that
  // the base still holds what each record wrote, puts back what was there, takes its lines out of the journal (a replay
  // of the journal must not bring it back) and marks the request undone. Signatures, types and structures are not undone.
  final List<JsonObject> pendingUndo = new ArrayList<>();

  void noteUndo(String op, Address x, String kind, JsonObject before, JsonObject after, int journalMark) {
    JsonObject r = new JsonObject();
    r.addProperty("id", writeId);
    r.addProperty("op", op);
    r.addProperty("at", h(x));
    r.addProperty("kind", kind);
    r.add("before", before);
    r.add("after", after);
    JsonArray lines = new JsonArray();
    for (int i = journalMark; i < pending.size(); i++) {
      JsonArray l = new JsonArray();
      l.add(pending.get(i)[0]);
      l.add(pending.get(i)[2]);
      lines.add(l);
    }
    r.add("journal", lines);
    pendingUndo.add(r);
  }

  List<JsonObject> readUndo() throws IOException {
    List<JsonObject> out = new ArrayList<>();
    if (undoLog == null || !Files.exists(undoLog)) return out;
    for (String s : Files.readAllLines(undoLog, StandardCharsets.UTF_8))
      if (!s.isBlank()) out.add(JsonParser.parseString(s).getAsJsonObject());
    return out;
  }

  /** the requests that can be undone, newest first */
  JsonElement undoList() throws IOException {
    List<JsonObject> all = readUndo();
    Set<String> undone = new HashSet<>();
    for (JsonObject r : all) if (r.has("undone")) undone.add(r.get("undone").getAsString());
    LinkedHashMap<String, JsonArray> groups = new LinkedHashMap<>();
    for (JsonObject r : all) {
      if (!r.has("id") || undone.contains(r.get("id").getAsString())) continue;
      String what = r.get("op").getAsString() + " " + r.get("at").getAsString() + " " +
          (r.getAsJsonObject("after").has("name") ? r.getAsJsonObject("after").get("name").getAsString() : "comment");
      groups.computeIfAbsent(r.get("id").getAsString(), k -> new JsonArray()).add(what);
    }
    List<String> ids = new ArrayList<>(groups.keySet());
    Collections.reverse(ids);
    JsonArray out = new JsonArray();
    for (String id : ids.subList(0, Math.min(ids.size(), 20))) {
      JsonObject o = new JsonObject();
      o.addProperty("id", id);
      JsonArray items = groups.get(id);
      o.addProperty("changes", items.size());
      JsonArray first = new JsonArray();
      for (int i = 0; i < Math.min(items.size(), 5); i++) first.add(items.get(i));
      o.add("first", first);
      out.add(o);
    }
    return out;
  }

  static String s(JsonObject o, String k) { return o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsString() : null; }

  /** {id?} - the newest request not undone yet, or this one. All or nothing for the base and the files:
   *  1 the records checked against a model of the state, newest first (a request that changed one place twice
   *    checks each step against the step after it, not against the final state);
   *  2 the journal files and the undo log prepared as temp files next to them (a target that cannot be written stops
   *    it here: nothing changed);
   *  3 the base changed in one transaction and saved (a failure: the transaction undone, the temp files dropped);
   *  4 the files replaced: each original to a backup, its temp file in its place; a failure there puts the backups
   *    back and the base forward again (the records' "after" re-applied and saved). */
  JsonElement undo(JsonObject a) throws Exception {
    List<JsonObject> all = readUndo();
    Set<String> undone = new HashSet<>();
    for (JsonObject r : all) if (r.has("undone")) undone.add(r.get("undone").getAsString());
    String id = str(a, "id", null);
    if (id == null)
      for (int i = all.size() - 1; i >= 0 && id == null; i--)
        if (all.get(i).has("id") && !undone.contains(all.get(i).get("id").getAsString())) id = all.get(i).get("id").getAsString();
    if (id == null) throw new IllegalArgumentException("nothing to undo");
    if (undone.contains(id)) throw new IllegalArgumentException("request " + id + " is undone already");
    List<JsonObject> recs = new ArrayList<>();
    for (JsonObject r : all) if (r.has("id") && r.get("id").getAsString().equals(id)) recs.add(r);
    if (recs.isEmpty()) throw new IllegalArgumentException("no request " + id);

    // 1: newest first against the model: each record must find what it wrote, then leaves what it found
    List<JsonObject> newestFirst = new ArrayList<>(recs);
    Collections.reverse(newestFirst);
    Map<String, String> model = new HashMap<>();
    List<String> stale = new ArrayList<>();
    for (JsonObject r : newestFirst) {
      for (String[] f : fields(r)) {
        String cur = model.containsKey(f[0]) ? model.get(f[0]) : current(f[0]);
        if (!Objects.equals(cur, f[2])) stale.add(f[0].replace('|', ' ') + " is " + cur + ", not " + f[2]);
        model.put(f[0], f[1]);
      }
    }
    if (!stale.isEmpty()) throw new IllegalStateException("changed since, not undone: " + String.join("; ", stale));

    // 2: the files' new contents, as temp files
    // a line the request wrote and the journal no longer holds (edited by hand, the file replaced) stops it: the base
    // would go back while the journal says something else. force: undo the base anyway, the journal as it is
    LinkedHashMap<Path, List<String>> files = new LinkedHashMap<>();
    List<String> missing = new ArrayList<>();
    for (JsonObject r : newestFirst)
      for (JsonElement je : r.getAsJsonArray("journal")) {
        JsonArray jl = je.getAsJsonArray();
        Path p = Paths.get(jl.get(0).getAsString());
        String text = jl.get(1).getAsString();
        List<String> lines = files.get(p);
        if (lines == null && Files.exists(p)) files.put(p, lines = new ArrayList<>(Files.readAllLines(p, StandardCharsets.UTF_8)));
        if (lines == null || !removeLast(lines, text))
          missing.add(p.getFileName() + ": " + text.replace("\n", "\\n"));
      }
    boolean force = a.has("force") && a.get("force").getAsBoolean();
    if (!missing.isEmpty() && !force)
      throw new IllegalStateException("not undone: the journal no longer holds what the request wrote (" + String.join("; ", missing)
          + ") - fix the journal, or force: undo the base and leave the journal as it is");
    if (!missing.isEmpty()) files.clear(); // force: not a line of any journal file changes, only undo.jsonl below
    JsonObject mark = new JsonObject();
    mark.addProperty("undone", id);
    List<String> log = new ArrayList<>(Files.readAllLines(undoLog, StandardCharsets.UTF_8));
    log.add(GSON.toJson(mark));
    files.put(undoLog, log);
    for (Path p : files.keySet())
      if (Files.exists(p) && !Files.isWritable(p)) throw new IllegalStateException("not undone: " + p + " is read-only");
    Map<Path, Path> temps = new LinkedHashMap<>();
    try {
      for (Map.Entry<Path, List<String>> e : files.entrySet()) {
        Path t = e.getKey().resolveSibling(e.getKey().getFileName() + ".undo-tmp");
        List<String> ls = e.getValue();
        Files.writeString(t, String.join("\n", ls) + (ls.isEmpty() ? "" : "\n"), StandardCharsets.UTF_8);
        temps.put(e.getKey(), t);
      }
    }
    catch (IOException e) {
      deleteAll(temps.values());
      throw new IllegalStateException("not undone: the files could not be prepared: " + e);
    }

    // 3: the base
    int tx = currentProgram.startTransaction("RtBridge undo " + id);
    boolean ok = false;
    JsonArray done = new JsonArray();
    try {
      for (JsonObject r : newestFirst) {
        applyRecord(r, true);
        JsonObject before = r.getAsJsonObject("before");
        done.add(r.get("op").getAsString() + " " + r.get("at").getAsString() + " -> " +
            (before.has("name") && !before.get("name").isJsonNull() ? before.get("name").getAsString() : "as before"));
      }
      ok = true;
    }
    finally {
      currentProgram.endTransaction(tx, ok);
      if (!ok) deleteAll(temps.values());
    }
    try {
      save();
    }
    catch (Exception e) {
      redo(recs);  // the base in memory as on disk again
      deleteAll(temps.values());
      throw new IllegalStateException("not undone: the base could not be saved: " + e);
    }

    // 4: the files
    List<Path> replaced = new ArrayList<>();
    try {
      for (Map.Entry<Path, Path> e : temps.entrySet()) {
        Path p = e.getKey(), bak = p.resolveSibling(p.getFileName() + ".undo-bak");
        if (Files.exists(p)) Files.move(p, bak, StandardCopyOption.REPLACE_EXISTING);
        replaced.add(p);
        Files.move(e.getValue(), p, StandardCopyOption.REPLACE_EXISTING);
      }
    }
    catch (IOException e) {
      for (Path p : replaced) {
        Path bak = p.resolveSibling(p.getFileName() + ".undo-bak");
        try { if (Files.exists(bak)) Files.move(bak, p, StandardCopyOption.REPLACE_EXISTING); }
        catch (IOException e2) { println("RtBridge: undo: " + bak + " not put back: " + e2); }
      }
      deleteAll(temps.values());
      redo(recs);
      save();
      throw new IllegalStateException("not undone: replacing the files failed, everything put back: " + e);
    }
    for (Path p : replaced) Files.deleteIfExists(p.resolveSibling(p.getFileName() + ".undo-bak"));
    JsonObject o = new JsonObject();
    o.addProperty("undone", id);
    o.add("changes", done);
    return o;
  }

  /** the state a record changed: {key, before, after}; keys "name|<at>|func|label", "comment|<at>|<type>" */
  List<String[]> fields(JsonObject r) {
    List<String[]> out = new ArrayList<>();
    String at = r.get("at").getAsString(), kind = r.get("kind").getAsString();
    JsonObject b = r.getAsJsonObject("before"), af = r.getAsJsonObject("after");
    if (r.get("op").getAsString().equals("rename")) {
      out.add(new String[] { "name|" + at + "|" + kind, s(b, "name"), s(af, "name") });
      if (af.has("comment"))
        out.add(new String[] { "comment|" + at + "|" + (kind.equals("func") ? "plate" : "pre"), s(b, "comment"), s(af, "comment") });
    }
    else out.add(new String[] { "comment|" + at + "|" + kind, s(b, "comment"), s(af, "comment") });
    return out;
  }

  String current(String key) throws Exception {
    String[] k = key.split("\\|");
    Address x = parseAddr(k[1]);
    if (k[0].equals("comment")) return currentProgram.getListing().getComment(CommentType.valueOf(k[2].toUpperCase()), x);
    if (k[2].equals("func")) {
      Function f = currentProgram.getFunctionManager().getFunctionAt(x);
      return f != null ? f.getName(true) : null;
    }
    return nameAt(x);
  }

  /** a record's change taken back (toBefore) or made again */
  void applyRecord(JsonObject r, boolean toBefore) throws Exception {
    Address x = parseAddr(r.get("at").getAsString());
    JsonObject before = r.getAsJsonObject("before"), after = r.getAsJsonObject("after");
    Listing l = currentProgram.getListing();
    FunctionManager fm = currentProgram.getFunctionManager();
    if (!r.get("op").getAsString().equals("rename")) {
      l.setComment(x, CommentType.valueOf(r.get("kind").getAsString().toUpperCase()), s(toBefore ? before : after, "comment"));
      return;
    }
    boolean asFunc = r.get("kind").getAsString().equals("func");
    boolean made = asFunc && !before.get("function").getAsBoolean();  // the rename created the function
    if (asFunc) {
      Function f = fm.getFunctionAt(x);
      if (toBefore) {
        if (made) { if (f != null) fm.removeFunction(x); }
        else if (f != null) {
          String bn = s(before, "name");
          if (bn == null || "DEFAULT".equals(s(before, "source"))) {
            f.setParentNamespace(currentProgram.getGlobalNamespace());
            f.setName(null, SourceType.DEFAULT);
          }
          else restoreName(f.getSymbol(), bn, s(before, "source"));
        }
      }
      else {
        if (f == null) {
          if (l.getInstructionAt(x) == null) new DisassembleCommand(x, null, true).applyTo(currentProgram);
          new CreateFunctionCmd(x).applyTo(currentProgram);
          f = made(x);
        }
        if (f != null) restoreName(f.getSymbol(), s(after, "name"), "USER_DEFINED");
      }
    }
    else {
      SymbolTable st = currentProgram.getSymbolTable();
      Symbol sym = st.getPrimarySymbol(x);
      String bn = s(before, "name");
      if (toBefore) {
        if (bn == null) { if (sym != null && sym.getSource() != SourceType.DEFAULT) sym.delete(); }
        else if (sym != null) restoreName(sym, bn, s(before, "source"));
      }
      else if (bn == null || sym == null || sym.getSource() == SourceType.DEFAULT) {
        String full = s(after, "name");
        Namespace ns = currentProgram.getGlobalNamespace();
        int i = full.lastIndexOf("::");
        if (i > 0) { ns = namespace(full.substring(0, i), true); full = full.substring(i + 2); }
        st.createLabel(x, full, ns, SourceType.USER_DEFINED).setPrimary();
      }
      else restoreName(sym, s(after, "name"), "USER_DEFINED");
    }
    if (after.has("comment")) l.setComment(x, asFunc ? CommentType.PLATE : CommentType.PRE, s(toBefore ? before : after, "comment"));
  }

  /** the records made again, oldest first, in a transaction of their own - after a failed undo */
  void redo(List<JsonObject> recs) throws Exception {
    int tx = currentProgram.startTransaction("RtBridge undo failed - redo");
    boolean ok = false;
    try {
      for (JsonObject r : recs) applyRecord(r, false);
      ok = true;
    }
    finally {
      currentProgram.endTransaction(tx, ok);
    }
  }

  static void deleteAll(Collection<Path> ps) {
    for (Path p : ps) try { Files.deleteIfExists(p); } catch (IOException e) { }
  }

  void restoreName(Symbol sym, String full, String source) throws Exception {
    Namespace ns = currentProgram.getGlobalNamespace();
    String name = full;
    int i = full.lastIndexOf("::");
    if (i > 0) { ns = namespace(full.substring(0, i), true); name = full.substring(i + 2); }
    SourceType st = source != null ? SourceType.valueOf(source) : SourceType.USER_DEFINED;
    sym.setNameAndNamespace(name, ns, st == SourceType.DEFAULT ? SourceType.USER_DEFINED : st);
  }

  /** the last block of lines equal to text (a multi-line entry: a C declaration) out of lines */
  static boolean removeLast(List<String> lines, String text) {
    String[] want = text.split("\n", -1);
    for (int i = lines.size() - want.length; i >= 0; i--) {
      boolean ok = true;
      for (int k = 0; k < want.length && ok; k++) ok = lines.get(i + k).equals(want[k]);
      if (ok) {
        for (int k = 0; k < want.length; k++) lines.remove(i);
        return true;
      }
    }
    return false;
  }

  static final Pattern CONVENTION = Pattern.compile("\\b(__cdecl|__stdcall|__thiscall|__fastcall|__vectorcall|__pascal)\\b");
  // the name before the argument list; C++ special names as Ghidra writes them too: ~Dtor, `scalar_deleting_destructor',
  // operator== / operator() / operator new; a decorated __stdcall name (_EnumProc@4) as Ghidra writes it back
  static final Pattern PROTO_NAME = Pattern.compile(
      "((?:[A-Za-z_]\\w*::)*(?:~[A-Za-z_]\\w*|`[^`']*'|operator\\s*(?:\\(\\)|\\[\\]|[^\\s\\w(]+|\\w+)|[A-Za-z_][\\w:~@$]*))\\s*\\(");
  static final Pattern PLAIN_NAME = Pattern.compile("[A-Za-z_]\\w*");

  // Register arguments, IDA style: "int __usercall f@<eax>(int a@<ecx>, char b@<dl>, Foo *p)". Ghidra's parser
  // reads the text without the annotations; the storage is then set by hand (custom storage): an annotated argument
  // in its register, the others on the stack in order after the return address. __userpurge is read the same way:
  // the stack purge stays what the analysis found from RET N.
  static final Pattern USERCALL = Pattern.compile("\\b(__usercall|__userpurge)\\b");
  static final Pattern REG_AT = Pattern.compile("@\\s*<\\s*(\\w+)\\s*>");
  static final Pattern NORETURN = Pattern.compile("\\bnoreturn\\b");
  static final Pattern C_COMMENT = Pattern.compile("/\\*.*?\\*/|//[^\\n]*", Pattern.DOTALL);
  static final Pattern SCOPED_TYPE = Pattern.compile("\\b[A-Za-z_]\\w*(?:::[A-Za-z_]\\w*)+\\b");  // A::B::C, whole
  static final Pattern POINTEE = Pattern.compile("\\b([A-Za-z_]\\w*)\\s*\\*");
  // what Ghidra's parser does not take: qualifiers (dropped: they change no layout) and a function pointer argument
  // "void (*cb)(Node *, uint)" (made a "void * cb": a code pointer either way)
  static final Pattern QUALIFIER = Pattern.compile("\\b(const|volatile)\\b");
  static final Pattern FUNC_PTR_ARG = Pattern.compile("[A-Za-z_][\\w\\s*]*?\\(\\s*\\*\\s*(\\w*)\\s*\\)\\s*\\([^()]*\\)");
  static final Set<String> C_WORDS = Set.of("void", "char", "short", "int", "long", "float", "double", "signed",
      "unsigned", "const", "volatile", "struct", "union", "enum", "bool", "__int64");

  /** {at, prototype: "int __thiscall Foo(void *this, float dt)" or "int __usercall Foo@<eax>(int a@<ecx>)"};
   *  the function keeps its own name. A pointer to a type nobody knows gets an empty placeholder structure
   *  (category /rt_auto), so "Node *" works before Node is laid out; the answer lists them in "placeholders". */
  JsonElement signature(JsonObject a) throws Exception {
    Function f = func(a);
    // a journal record (exact: true - rt apply, with or without --journal) names the function's entry: a function
    // that only contains the address now (it was merged into this one) is not the one the prototype was written for
    boolean exact = a.has("exact") && a.get("exact").getAsBoolean();
    if (exact && !f.getEntryPoint().equals(addr(a, "at")))
      throw new IllegalArgumentException("no function starts at " + h(addr(a, "at")) + " (inside " + f.getName(true)
                                         + ": merged away?) - the journal's prototype is not applied to it");
    String original = str(a, "prototype", "");
    // comments out first: the journal keeps the text on one line, where a // comment would swallow the rest
    String plain = C_COMMENT.matcher(original).replaceAll(" ").replaceAll("\\s+", " ").trim();
    // a keepregs model as Ghidra writes it (__cdecl_rt_keep_EDX) is its standard convention: a new signature
    // sets the convention, the kept registers are set again with keepregs
    plain = KEEP_CONV.matcher(plain).replaceAll("$1");
    boolean user = USERCALL.matcher(plain).find() || REG_AT.matcher(plain).find();
    // "noreturn" (Ghidra writes it so) is the function's flag, not part of the C its parser reads
    boolean noReturn = NORETURN.matcher(plain).find();
    String text = NORETURN.matcher(USERCALL.matcher(plain).replaceAll(" ")).replaceAll(" ").trim();
    // register annotations out of the text, each remembered with the position it stood at
    List<Integer> at = new ArrayList<>();
    List<String> regNames = new ArrayList<>();
    StringBuilder sb = new StringBuilder();
    int last = 0;
    java.util.regex.Matcher m;
    for (m = REG_AT.matcher(text); m.find(); ) {
      sb.append(text, last, m.start());
      at.add(sb.length());
      regNames.add(m.group(1));
      last = m.end();
    }
    text = sb.append(text.substring(last)).toString();
    m = PROTO_NAME.matcher(text);
    if (!m.find()) throw new IllegalArgumentException("prototype: <return type> [convention] <name>(<args>)");
    int open = m.end() - 1;  // the argument list's '('
    // Ghidra's parser takes no calling convention and no namespaces: both are set apart. The function's own
    // convention stands before its name; one inside a function pointer argument is only dropped
    java.util.regex.Matcher cm = CONVENTION.matcher(text.substring(0, m.start(1)));
    String conv = cm.find() ? cm.group(1) : null;
    if (user && conv != null) throw new IllegalArgumentException("prototype: register arguments (@<reg>) with " + conv);
    Map<Integer, String> regs = new HashMap<>();  // -1: the return value, else the argument's index
    for (int i = 0; i < at.size(); i++) {
      int pos = at.get(i);
      int idx = -1;
      if (pos > open) {
        idx = 0;
        for (int k = open + 1, depth = 1; k < pos; k++) {
          char c = text.charAt(k);
          if (c == '(') depth++;
          else if (c == ')') depth--;
          else if (c == ',' && depth == 1) idx++;
        }
      }
      if (regs.put(idx, regNames.get(i)) != null)
        throw new IllegalArgumentException("prototype: two registers for " + (idx < 0 ? "the return value" : "argument " + (idx + 1)));
    }
    // the function's own name in place of the one given; A::B::C types (not the name: Ns::Fn) become A_B_C
    String ret = parserText(text.substring(0, m.start(1)));
    String args = "(" + parserText(FUNC_PTR_ARG.matcher(CONVENTION.matcher(text.substring(open + 1)).replaceAll(" "))
                                  .replaceAll("void * $1"));
    // a space after the return type: "char *name(" would reach Ghidra's parser as the name "*name"
    // Ghidra's parser takes a plain identifier only: a C++ special name (~T, operator==) is parsed as a stand-in
    boolean plainName = PLAIN_NAME.matcher(f.getName()).matches();
    text = ret.stripTrailing() + " " + (plainName ? f.getName() : "rt_name") + text.substring(m.end(1), open) + args;
    importTypesIn(text);
    JsonArray made = placeholders(ret + args);
    FunctionSignatureParser p = new FunctionSignatureParser(currentProgram.getDataTypeManager(), picker);
    FunctionDefinitionDataType sig = p.parse(plainName ? f.getSignature() : null, text);
    if (!plainName) sig.setName(f.getName());
    if (conv != null) sig.setCallingConvention(conv);
    // the parser starts from the function's old signature: a register prototype must not keep its convention
    // (a __thiscall would add a hidden this and shift every register by one)
    if (user) sig.setCallingConvention(Function.UNKNOWN_CALLING_CONVENTION_STRING);
    int purge = knownPurge(f);  // unknown to Ghidra: the RETs
    if (f.hasCustomVariableStorage()) f.setCustomVariableStorage(false);  // a register prototype given earlier
    ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(f.getEntryPoint(), sig, SourceType.USER_DEFINED);
    if (!cmd.applyTo(currentProgram)) throw new RuntimeException(cmd.getStatusMsg());
    if (noReturn && !f.hasNoReturn()) f.setNoReturn(true);  // only set: older journals do not write the word
    if (user) registerStorage(f, sig, regs, purge);
    else {  // Ghidra may keep the purge of the signature before: the RETs say what the function removes
      int rp = retPurge(f);
      if (rp != Function.UNKNOWN_STACK_DEPTH_CHANGE && f.getStackPurgeSize() != rp) f.setStackPurgeSize(rp);
    }
    // a register prototype is journaled as given: Ghidra's own text of it has no registers
    log(f.getEntryPoint(), "signature", f.getName(true), user ? plain : f.getSignature().getPrototypeString(true));
    JsonObject o = addrInfo(f.getEntryPoint());
    if (made.size() > 0) o.add("placeholders", made);
    return o;
  }

  /** a piece of a prototype as Ghidra's parser takes it: no calling convention, no const/volatile, A::B::C as A_B_C */
  static String parserText(String s) {
    s = CONVENTION.matcher(s).replaceAll(" ");
    s = QUALIFIER.matcher(s).replaceAll(" ");
    return SCOPED_TYPE.matcher(s).replaceAll(r -> r.group().replace("::", "_"));
  }

  /** each argument of sig - the arguments as given, no hidden ones of a convention - in its register (regs: index ->
   *  register, -1 the return value) or on the stack after the return address (x64: after the 32-byte home space as
   *  well); an unannotated return where the default convention returns it; the stack purge the analysis found
   *  (RET N) is kept */
  void registerStorage(Function f, FunctionDefinitionDataType sig, Map<Integer, String> regs, int purge) throws Exception {
    Program pr = currentProgram;
    ParameterDefinition[] args = sig.getArguments();
    for (int i : regs.keySet())
      if (i >= args.length) throw new IllegalArgumentException("prototype: a register on argument " + (i + 1) + " of " + args.length);
    int slot = pr.getDefaultPointerSize(), stack = slot == 8 ? 8 + 32 : slot;
    List<Variable> ps = new ArrayList<>();
    Map<Register, String> taken = new HashMap<>();  // base register -> the argument holding it
    for (int i = 0; i < args.length; i++) {
      DataType dt = args[i].getDataType();
      String name = args[i].getName() != null && !args[i].getName().isEmpty() ? args[i].getName() : "param_" + (i + 1);
      VariableStorage vs;
      if (regs.containsKey(i)) {
        Register r = register(regs.get(i), dt.getLength());
        String other = taken.put(r.getBaseRegister(), name);
        if (other != null)
          throw new IllegalArgumentException("prototype: " + other + " and " + name + " share " + r.getBaseRegister().getName());
        vs = new VariableStorage(pr, r);
      }
      else {
        vs = new VariableStorage(pr, stack, dt.getLength());
        stack += (dt.getLength() + slot - 1) / slot * slot;
      }
      ps.add(new ParameterImpl(name, dt, vs, pr, SourceType.USER_DEFINED));
    }
    DataType rt = sig.getReturnType();
    VariableStorage rs;
    if (regs.containsKey(-1)) {
      if (rt instanceof VoidDataType) throw new IllegalArgumentException("prototype: a register for a void return");
      rs = new VariableStorage(pr, register(regs.get(-1), rt.getLength()));
    }
    else rs = pr.getCompilerSpec().getDefaultCallingConvention().getReturnLocation(rt, pr);
    f.updateFunction(Function.UNKNOWN_CALLING_CONVENTION_STRING, new ReturnParameterImpl(rt, rs, pr), ps,
                     Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED);
    f.setStackPurgeSize(purge);
  }

  /** the stack purge the code shows: the one every RET of the function agrees on (RET - 0, RET N - N), else Ghidra's
   *  (a signature sets that one: it is what is checked, not the evidence); unknown if neither says */
  int knownPurge(Function f) {
    int r = retPurge(f);
    return r != Function.UNKNOWN_STACK_DEPTH_CHANGE ? r : f.getStackPurgeSize();
  }

  /** a function made here (the bridge runs no analysis: Ghidra's stack analysis never sees it) gets the purge its
   *  RETs show, where Ghidra has none - else its callers' stack is unknown to the decompiler and to rt abi */
  Function made(Address x) throws Exception {
    Function f = currentProgram.getFunctionManager().getFunctionAt(x);
    if (f != null && f.getStackPurgeSize() == Function.UNKNOWN_STACK_DEPTH_CHANGE) {
      int rp = retPurge(f);
      if (rp != Function.UNKNOWN_STACK_DEPTH_CHANGE) f.setStackPurgeSize(rp);
    }
    return f;
  }

  /** the purge every RET of the function agrees on, unknown if they differ; with no RET at all (it leaves only by
   *  tail jumps, as an initializer that jumps into an update), the purge of the functions it jumps to with the
   *  stack depth at each jump added, when every one is known and they agree - the target's RET pops what is on the
   *  stack then: a jump at the entry's depth gives this one the target's purge, one after PUSH extra (POP EDX; PUSH
   *  42; PUSH EDX; JMP G: depth -4) the target's 8 less 4. The hook of a replacement is made with
   *  it: ret 0 there left the caller's stack 4 bytes off */
  int retPurge(Function f) {
    Set<Long> rets = new HashSet<>();
    List<Instruction> jumps = new ArrayList<>();
    FunctionManager fm = currentProgram.getFunctionManager();
    for (Instruction in : currentProgram.getListing().getInstructions(f.getBody(), true)) {
      String mn = in.getMnemonicString();
      if (mn.equals("RET")) {
        Scalar s = in.getNumOperands() > 0 ? in.getScalar(0) : null;
        rets.add(s == null ? 0L : s.getUnsignedValue());
      }
      else if (mn.equals("JMP")) jumps.add(in);
    }
    if (rets.size() == 1) return rets.iterator().next().intValue();
    if (!rets.isEmpty()) return Function.UNKNOWN_STACK_DEPTH_CHANGE;
    Set<Integer> tails = new HashSet<>();
    ghidra.app.cmd.function.CallDepthChangeInfo depth = null;
    for (Instruction in : jumps)
      for (Address t : in.getFlows()) {
        Function g = fm.getFunctionAt(t);
        if (g == null || g.equals(f)) continue;
        if (depth == null) {
          try { depth = new ghidra.app.cmd.function.CallDepthChangeInfo(f, monitor); }
          catch (ghidra.util.exception.CancelledException e) { return Function.UNKNOWN_STACK_DEPTH_CHANGE; }
        }
        int p = g.getStackPurgeSize(), d = depth.getSPDepth(in.getAddress());
        tails.add(p == Function.UNKNOWN_STACK_DEPTH_CHANGE || d == Function.INVALID_STACK_DEPTH_CHANGE || p + d < 0
                  ? Function.UNKNOWN_STACK_DEPTH_CHANGE : p + d);
      }
    if (tails.size() == 1) return tails.iterator().next();
    return Function.UNKNOWN_STACK_DEPTH_CHANGE;
  }

  /** a register by name, narrowed to the value's size where it is smaller (EAX for a char -> AL) */
  Register register(String name, int size) {
    Register r = currentProgram.getRegister(name.toUpperCase());
    if (r == null) throw new IllegalArgumentException("prototype: no register " + name);
    if (size > r.getMinimumByteSize())
      throw new IllegalArgumentException("prototype: " + size + " bytes do not fit " + r.getName());
    if (size > 0 && size < r.getMinimumByteSize()) {
      Register sub = currentProgram.getLanguage().getRegister(r.getAddress(), size);
      if (sub == null) throw new IllegalArgumentException("prototype: " + r.getName() + " has no " + size + "-byte part");
      r = sub;
    }
    return r;
  }

  /** empty structures (category /rt_auto) for the names text points to that no program, archive or built-in type has */
  JsonArray placeholders(String text) throws Exception {
    JsonArray made = new JsonArray();
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    for (java.util.regex.Matcher m = POINTEE.matcher(text); m.find(); ) {
      String w = m.group(1);
      if (C_WORDS.contains(w) || findType(w) != null) continue;
      List<DataType> out = new ArrayList<>();
      BuiltInDataTypeManager.getDataTypeManager().findDataTypes(w, out);
      if (!out.isEmpty()) continue;
      StructureDataType s = new StructureDataType(new CategoryPath("/rt_auto"), w, 0, dtm);
      s.setDescription("placeholder made by rt sig: a pointer to it was used before its layout was known");
      dtm.resolve(s, DataTypeConflictHandler.DEFAULT_HANDLER);
      made.add(w);
    }
    return made;
  }

  /** a function's custom storage: "name: storage" per argument and the return value */
  JsonArray storageOf(Function f) {
    JsonArray s = new JsonArray();
    s.add("return: " + f.getReturn().getVariableStorage());
    for (Parameter p : f.getParameters()) s.add(p.getName() + ": " + p.getVariableStorage());
    return s;
  }

  // ---------- types ----------
  List<DataTypeManager> archives;

  /** Ghidra's own archives for this program's pointer size: Windows SDK + C library. */
  List<DataTypeManager> archives() throws Exception {
    if (archives != null) return archives;
    archives = new ArrayList<>();
    boolean wide = currentProgram.getDefaultPointerSize() == 8;
    String[] names = { wide ? "win32/windows_vs12_64.gdt" : "win32/windows_vs12_32.gdt",
                       wide ? "generic/generic_clib_64.gdt" : "generic/generic_clib.gdt" };
    for (String n : names) {
      generic.jar.ResourceFile f = ghidra.framework.Application.getModuleDataFile("Base", "typeinfo/" + n);
      if (f != null && f.exists()) archives.add(FileDataTypeManager.openFileArchive(f, false));
    }
    return archives;
  }

  /** a type of the program, else of the standard archives (copied into the program). */
  DataType findType(String name) throws Exception {
    List<DataType> out = new ArrayList<>();
    currentProgram.getDataTypeManager().findDataTypes(name, out);
    if (!out.isEmpty()) return out.get(0);
    for (DataTypeManager m : archives()) {
      m.findDataTypes(name, out);
      if (!out.isEmpty()) return currentProgram.getDataTypeManager().resolve(out.get(0), DataTypeConflictHandler.DEFAULT_HANDLER);
    }
    return null;
  }

  /** Ghidra's parsers give up on a name with several types (e.g. GUID in two categories) unless a
   *  service picks one: the program's type in the root category first, else the first by path. */
  ghidra.app.services.DataTypeQueryService picker = new ghidra.app.services.DataTypeQueryService() {
    public List<DataType> getSortedDataTypeList() { return List.of(); }
    public List<CategoryPath> getSortedCategoryPathList() { return List.of(); }
    @SuppressWarnings("removal") public DataType getDataType(String name) { return pick(name); }
    public DataType promptForDataType(String name) { return pick(name); }
    public List<DataType> findDataTypes(String name, TaskMonitor m) { DataType d = pick(name); return d == null ? List.of() : List.of(d); }
    public List<DataType> getDataTypesByPath(DataTypePath path) { DataType d = currentProgram.getDataTypeManager().getDataType(path); return d == null ? List.of() : List.of(d); }
    public DataType getProgramDataTypeByPath(DataTypePath path) { return currentProgram.getDataTypeManager().getDataType(path); }
  };

  DataType pick(String name) {
    List<DataType> out = new ArrayList<>();
    currentProgram.getDataTypeManager().findDataTypes(name, out);
    if (out.isEmpty()) return null;
    out.sort(Comparator.comparing((DataType d) -> !d.getCategoryPath().isRoot()).thenComparing(DataType::getPathName));
    return out.get(0);
  }

  /** names used in a type string or prototype that the program lacks are pulled from the archives */
  void importTypesIn(String text) throws Exception {
    java.util.regex.Matcher m = Pattern.compile("[A-Za-z_]\\w*").matcher(text);
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    while (m.find()) {
      String w = m.group();
      List<DataType> out = new ArrayList<>();
      dtm.findDataTypes(w, out);
      if (out.isEmpty()) findType(w);
    }
  }

  // structC's text: "struct X {", "  <declaration>; // +0x<offset>[ type: <Ghidra type>]", "  char _pad_<offset>[n];",
  // "};" - a declaration as declC writes it: int m[2][3], int (*p)[3], int (*a[4])[3]; the field's name is its last
  // identifier. "type:" - the exact type where Ghidra's C parser reads the declarator wrong (int (*p)[3] -> int[3])
  static final Pattern STRUCTC_BLOCK = Pattern.compile("struct (\\w+) \\{\\n(.*?)\\n\\};", Pattern.DOTALL);
  static final Pattern STRUCTC_FIELD = Pattern.compile("^\\s+(.*?); // \\+0x([0-9A-Fa-f]+)(?: type: (.+?))?\\s*$", Pattern.MULTILINE);
  static final Pattern C_IDENT = Pattern.compile("[A-Za-z_]\\w*");
  static final Pattern STRUCTC_PAD = Pattern.compile("^\\s+char _pad_([0-9A-Fa-f]+)\\[(\\d+)\\];\\s*$", Pattern.MULTILINE);

  /** a structure structC wrote (laid out by hand: the field op): name -> {field -> offset, "" -> size}; the last
   *  definition of a name wins, as in the parser. types gets name -> {field -> its "type:"} */
  static Map<String, Map<String, Integer>> handLayouts(String c, Map<String, Map<String, String>> types) {
    Map<String, Map<String, Integer>> r = new HashMap<>();
    java.util.regex.Matcher bm = STRUCTC_BLOCK.matcher(c.replace("\r\n", "\n"));
    while (bm.find()) {
      Map<String, Integer> offs = new LinkedHashMap<>();
      Map<String, String> ts = new HashMap<>();
      java.util.regex.Matcher fm = STRUCTC_FIELD.matcher(bm.group(2));
      while (fm.find()) {
        String name = null;
        for (java.util.regex.Matcher im = C_IDENT.matcher(fm.group(1)); im.find(); ) name = im.group();
        if (name == null) continue;
        offs.put(name, Integer.parseInt(fm.group(2), 16));
        if (fm.group(3) != null) ts.put(name, fm.group(3));
      }
      if (offs.isEmpty()) continue;  // not structC's: no offsets
      int end = 0;
      java.util.regex.Matcher pm = STRUCTC_PAD.matcher(bm.group(2));
      while (pm.find()) end = Math.max(end, Integer.parseInt(pm.group(1), 16) + Integer.parseInt(pm.group(2)));
      offs.put("", end);
      r.put(bm.group(1), offs);
      types.put(bm.group(1), ts);
    }
    return r;
  }

  /** declare's conflict handler: what the text defines replaces the program's type of that name; a structure the text
   *  only refers to (`struct X *` - the parser makes an empty X) never replaces a defined one: it would wipe it, here
   *  and in every type and field that uses it (resolve follows the pointers with the same handler) */
  static final DataTypeConflictHandler KEEP_REFERENCED = new DataTypeConflictHandler() {
    @Override
    public ConflictResult resolveConflict(DataType added, DataType existing) {
      if (added instanceof Composite a && empty(a) && existing instanceof Composite e && !empty(e))
        return ConflictResult.USE_EXISTING;
      return ConflictResult.REPLACE_EXISTING;
    }

    @Override
    public boolean shouldUpdate(DataType sourceDataType, DataType localDataType) {
      return false;
    }

    @Override
    public DataTypeConflictHandler getSubsequentHandler() {
      return this;
    }
  };

  /** a composite with no field: what the parser makes of `struct X;` or of `struct X *` alone (not always flagged
   *  "not yet defined": it may say it is one byte long) */
  static boolean empty(Composite c) {
    return c.isNotYetDefined() || c.getNumDefinedComponents() == 0;
  }

  /** {regex, dry?} - remove the program's types whose path matches and that nothing uses: no other type holds or
   *  points to them, no data, function or variable has them. Leftovers of declarations made again (the anonymous
   *  function definitions /functions/_func_N of a vtable declared twice): no journal makes them, so a rebuild has none.
   *  Repeated until nothing more goes (a function definition is used only by its pointer type) */
  JsonElement purgeTypes(JsonObject a) throws Exception {
    Pattern rx = Pattern.compile(str(a, "regex", ""));
    boolean dry = a.has("dry") && a.get("dry").getAsBoolean();
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    // types the program's own things use: data, function signatures and variables
    Set<String> used = new HashSet<>();  // by path, the types under pointers and arrays too
    java.util.function.Consumer<DataType> use = new java.util.function.Consumer<>() {
      public void accept(DataType t) {
        while (t != null && used.add(t.getPathName())) {
          if (t instanceof Pointer pt) t = pt.getDataType();
          else if (t instanceof Array ar) t = ar.getDataType();
          else if (t instanceof TypeDef td) t = td.getDataType();
          else t = null;
        }
      }
    };
    for (Data d : currentProgram.getListing().getDefinedData(true)) use.accept(d.getDataType());
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      use.accept(f.getReturnType());
      for (Parameter p : f.getParameters()) use.accept(p.getDataType());
      for (Variable v : f.getLocalVariables()) use.accept(v.getDataType());
    }
    JsonArray gone = new JsonArray();
    for (boolean more = true; more; ) {
      more = false;
      List<DataType> all = new ArrayList<>();
      dtm.getAllDataTypes().forEachRemaining(all::add);
      for (DataType dt : all) {
        if (!rx.matcher(dt.getPathName()).find() || used.contains(dt.getPathName())) continue;
        if (dt.getParents() != null && !dt.getParents().isEmpty()) continue;
        gone.add(dt.getPathName());
        if (!dry) { dtm.remove(dt, monitor); more = true; }
      }
    }
    JsonObject o = new JsonObject();
    o.addProperty("removed", gone.size());
    o.add("types", gone);
    return o;
  }

  /** a defined (not empty) composite of that name somewhere in the program's types */
  boolean hasDefined(String name) {
    List<DataType> found = new ArrayList<>();
    currentProgram.getDataTypeManager().findDataTypes(name, found);
    for (DataType d : found) if (d instanceof Composite c && !empty(c)) return true;
    return false;
  }

  /** {c: "struct Foo { int a; float b[4]; }; typedef Foo *PFoo;"} into the program's types. A structure structC wrote
   *  (the field op's journal) is laid out again by hand: non-packed, each field at the offset its comment gives,
   *  whatever a compiler (or a packed Ghidra structure: undefined3 takes 4 bytes there) would do */
  JsonElement declare(JsonObject a) throws Exception {
    String c = str(a, "c", "");
    importTypesIn(c);
    Map<String, Map<String, String>> handTypes = new HashMap<>();
    Map<String, Map<String, Integer>> hand = handLayouts(c, handTypes);
    DataTypeParser typeParser = new DataTypeParser(currentProgram.getDataTypeManager(), currentProgram.getDataTypeManager(),
        picker, DataTypeParser.AllowedDataTypes.ALL);
    List<DataTypeManager> subs = new ArrayList<>();
    subs.add(currentProgram.getDataTypeManager());
    subs.addAll(archives());
    // the parser stores each type into the program as it reads it, the empty X of a `struct X *` too - over a defined
    // X, wiping it everywhere it is used. A structure the text only refers to (no `struct X {` in it) is copied first
    // and put back after the parse if it came out empty
    Map<String, Structure> keep = new HashMap<>();
    Set<String> definedHere = new HashSet<>();
    java.util.regex.Matcher dm = Pattern.compile("\\b(?:struct|union)\\s+(\\w+)\\s*\\{").matcher(c);
    while (dm.find()) definedHere.add(dm.group(1));
    java.util.regex.Matcher rm2 = Pattern.compile("\\b(?:struct|union)\\s+(\\w+)").matcher(c);
    while (rm2.find()) {
      String n = rm2.group(1);
      if (definedHere.contains(n) || keep.containsKey(n)) continue;
      List<DataType> found = new ArrayList<>();
      currentProgram.getDataTypeManager().findDataTypes(n, found);
      for (DataType d : found)
        if (d instanceof Structure s && !empty(s)) { keep.put(n, (Structure) s.copy(null)); break; }
    }
    ghidra.app.util.cparser.C.CParser p =
        new ghidra.app.util.cparser.C.CParser(currentProgram.getDataTypeManager(), true, subs.toArray(new DataTypeManager[0]));
    p.parse(c);
    for (Map.Entry<String, Structure> e : keep.entrySet()) {
      List<DataType> found = new ArrayList<>();
      currentProgram.getDataTypeManager().findDataTypes(e.getKey(), found);
      for (DataType d : found)
        if (d instanceof Structure s && empty(s) && s.getCategoryPath().equals(e.getValue().getCategoryPath())) s.replaceWith(e.getValue());
    }
    JsonArray r = new JsonArray();
    // a structure laid out by hand that holds another one by value (Node { Entry key; }) is laid out after it:
    // laid out first, it would take the parse's size of the inner one (aligned) and lose a field to the overlap
    List<DataType> order = new ArrayList<>();
    for (Map<String, DataType> map : List.of(p.getComposites(), p.getTypes(), p.getEnums())) order.addAll(map.values());
    Map<String, Set<String>> inner = new HashMap<>();
    for (DataType dt : order)
      if (dt instanceof Structure s && hand.containsKey(s.getName())) {
        Set<String> in = new HashSet<>();
        for (DataTypeComponent dc : s.getDefinedComponents()) {
          DataType t = dc.getDataType();
          while (t instanceof Array arr) t = arr.getDataType();
          if (t instanceof Structure is && hand.containsKey(is.getName()) && !is.getName().equals(s.getName())) in.add(is.getName());
        }
        inner.put(s.getName(), in);
      }
    Map<String, Integer> depth = new HashMap<>();
    for (String n : inner.keySet()) handDepth(n, inner, depth, new HashSet<>());
    // first every type resolved, then the hand layouts innermost first: a later resolve would put the parse's
    // (aligned) inner structure back under a layout already made
    List<DataType> got = new ArrayList<>();
    for (DataType dt : order) {
      if (dt instanceof Composite comp && empty(comp) && hasDefined(comp.getName())) continue;
      got.add(currentProgram.getDataTypeManager().resolve(dt, KEEP_REFERENCED));
    }
    List<Structure> handLaid = new ArrayList<>();
    for (DataType g : got) if (g instanceof Structure st && hand.containsKey(st.getName())) handLaid.add(st);
    handLaid.sort(Comparator.comparingInt(s -> depth.getOrDefault(s.getName(), 0)));
    for (Structure st : handLaid) {
      // by hand: the fields at their offsets in a non-packed structure, the _pad_ gaps empty bytes again
      Map<String, Integer> offs = hand.get(st.getName());
      Map<String, String> exact = handTypes.getOrDefault(st.getName(), Map.of());
      int size = offs.get("");
      List<DataTypeComponent> fields = new ArrayList<>();
      Map<String, DataType> typeOf = new HashMap<>();
      for (DataTypeComponent dc : st.getDefinedComponents()) {
        String f = dc.getFieldName();
        if (f == null || f.startsWith("_pad_") || !offs.containsKey(f)) continue;
        DataType t = exact.containsKey(f) ? typeParser.parse(exact.get(f)) : dc.getDataType();
        fields.add(dc);
        typeOf.put(f, t);
        size = Math.max(size, offs.get(f) + Math.max(1, t.getLength()));
      }
      Set<String> placed = typeOf.keySet();
      // a field the text names that the parse did not give back would vanish without a word: stop instead
      List<String> lost = new ArrayList<>();
      for (String f : offs.keySet()) if (!f.isEmpty() && !placed.contains(f)) lost.add(f);
      if (!lost.isEmpty())
        throw new IllegalStateException(st.getName() + ": fields not read back from the C text: " + String.join(", ", lost));
      StructureDataType ns = new StructureDataType(st.getCategoryPath(), st.getName(), size, st.getDataTypeManager());
      for (DataTypeComponent dc : fields) {
        DataType t = typeOf.get(dc.getFieldName());
        ns.replaceAtOffset(offs.get(dc.getFieldName()), t, t.getLength() > 0 ? t.getLength() : dc.getLength(),
            dc.getFieldName(), dc.getComment());
      }
      st.replaceWith(ns);
    }
    for (DataType g : got) {
      if (g instanceof Structure st && !hand.containsKey(st.getName())) { // other _pad_ fillers (older journals) back to undefined bytes
        for (DataTypeComponent dc : st.getDefinedComponents())
          if (dc.getFieldName() != null && dc.getFieldName().startsWith("_pad_")) st.clearAtOffset(dc.getOffset());
      }
      r.add(g.getPathName() + " (" + g.getLength() + " bytes)");
      // the empty placeholder rt sig made for this name before its layout was known (/rt_auto/Name): every use of
      // it (prototypes, fields, data) now takes the declared type - a structure, or a typedef naming one (an alias)
      DataType ph = currentProgram.getDataTypeManager().getDataType(new CategoryPath("/rt_auto"), g.getName());
      if (ph instanceof Structure ps && ps.isZeroLength() && ph != g && (g instanceof Composite || g instanceof TypeDef)) {
        currentProgram.getDataTypeManager().replaceDataType(ph, g, false);
        r.add("/rt_auto/" + g.getName() + " -> " + g.getPathName() + " (placeholder replaced)");
      }
    }
    if (journal != null) journalLine(journalSibling("_types.h"), null, c.strip());
    return r;
  }

  /** how deep a hand-laid structure nests other hand-laid ones by value (0: none) - the order to lay them out in */
  static int handDepth(String n, Map<String, Set<String>> inner, Map<String, Integer> depth, Set<String> seen) {
    if (depth.containsKey(n)) return depth.get(n);
    if (!seen.add(n)) return 0;  // a cycle by value cannot be; do not loop on a bad text
    int d = 0;
    for (String i : inner.getOrDefault(n, Set.of())) d = Math.max(d, 1 + handDepth(i, inner, depth, seen));
    depth.put(n, d);
    return d;
  }

  /** {name} - a type from the standard archives into the program */
  JsonElement typeImport(JsonObject a) throws Exception {
    DataType dt = findType(str(a, "name", ""));
    if (dt == null) throw new IllegalArgumentException("no type '" + str(a, "name", "") + "' in the program or the standard archives");
    JsonObject o = new JsonObject();
    o.addProperty("type", dt.getPathName());
    o.addProperty("size", dt.getLength());
    o.addProperty("c", dt instanceof Composite ? ((Composite) dt).toString() : dt.getDisplayName());
    return o;
  }

  /** {name} - a type's layout */
  JsonElement typeShow(JsonObject a) throws Exception {
    String name = str(a, "name", "");
    List<DataType> out = new ArrayList<>();
    currentProgram.getDataTypeManager().findDataTypes(name, out);
    if (out.isEmpty()) for (DataTypeManager m : archives()) { m.findDataTypes(name, out); if (!out.isEmpty()) break; }
    if (out.isEmpty()) throw new IllegalArgumentException("no type '" + name + "'");
    DataType dt = out.get(0);
    JsonObject o = new JsonObject();
    o.addProperty("type", dt.getPathName());
    o.addProperty("size", dt.getLength());
    o.addProperty("in_program", dt.getDataTypeManager() == currentProgram.getDataTypeManager());
    if (dt instanceof Composite comp) {
      JsonArray fields = new JsonArray();
      for (DataTypeComponent f : comp.getDefinedComponents()) {
        fields.add(String.format("+0x%X %s %s", f.getOffset(), f.getDataType().getDisplayName(), f.getFieldName()));
      }
      o.add("fields", fields);
    }
    else if (dt instanceof TypeDef td) {
      o.addProperty("typedef_of", td.getBaseDataType().getDisplayName());
    }
    return o;
  }

  // ---------- vtables, typed reads, summaries, structs field by field ----------
  /** {at, limit?} - a table of code pointers: slot, offset, target, its function. Stops at the first value that is
   *  not code, or at the next table (a slot address with a name of its own - `...vftable`, a COL pointer). */
  JsonElement vtable(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    int limit = limit(a, "limit", 512);
    Memory mem = currentProgram.getMemory();
    int ptr = currentProgram.getDefaultPointerSize();
    JsonArray r = new JsonArray();
    for (int i = 0; i < limit; i++) {
      Address slot = x.add((long) i * ptr);
      if (i > 0) {
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(slot);
        if (s != null && s.getSource() != SourceType.DEFAULT) break;
      }
      long v;
      try { v = ptr == 8 ? mem.getLong(slot) : mem.getInt(slot) & 0xFFFFFFFFL; }
      catch (MemoryAccessException e) { break; }
      Address t = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v);
      MemoryBlock b = mem.getBlock(t);
      if (b == null || !b.isExecute()) break;
      // an image in one executable section (a packed exe's dump): data pointers look like code - want a function or code
      if (currentProgram.getFunctionManager().getFunctionAt(t) == null && currentProgram.getListing().getInstructionAt(t) == null) break;
      JsonObject o = new JsonObject();
      o.addProperty("slot", i);
      o.addProperty("offset", String.format("+0x%X", i * ptr));
      o.addProperty("target", h(t));
      Function f = currentProgram.getFunctionManager().getFunctionAt(t);
      o.addProperty("name", f != null ? f.getName(true) : nameAt(t) != null ? nameAt(t) : "(no function)");
      r.add(o);
    }
    return r;
  }

  /** {at, type: u8|i8|u16|i16|u32|i32|u64|f32|f64|ptr|str, count?} - values as numbers, pointers with their names */
  JsonElement readValues(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    String type = str(a, "type", "u32").toLowerCase();
    int count = limit(a, "count", 1);
    if (count > 4096) throw new IllegalArgumentException("count must be <= 4096");
    Memory mem = currentProgram.getMemory();
    JsonArray r = new JsonArray();
    if (type.equals("str")) {
      for (int i = 0; i < count; i++) {
        StringBuilder sb = new StringBuilder();
        Address p = x;
        for (int n = 0; n < 4096; n++, p = p.add(1)) {
          byte c = mem.getByte(p);
          if (c == 0) break;
          sb.append((char) (c & 0xFF));
        }
        JsonObject o = new JsonObject();
        o.addProperty("address", h(x));
        o.addProperty("value", sb.toString());
        r.add(o);
        x = p.add(1);
      }
      return r;
    }
    int size;
    switch (type) {
      case "u8": case "i8": size = 1; break;
      case "u16": case "i16": size = 2; break;
      case "u32": case "i32": case "f32": size = 4; break;
      case "u64": case "f64": size = 8; break;
      case "ptr": size = currentProgram.getDefaultPointerSize(); break;
      default: throw new IllegalArgumentException("type: u8 i8 u16 i16 u32 i32 u64 f32 f64 ptr str");
    }
    for (int i = 0; i < count; i++) {
      Address p = x.add((long) i * size);
      JsonObject o = new JsonObject();
      o.addProperty("address", h(p));
      switch (type) {
        case "u8": o.addProperty("value", mem.getByte(p) & 0xFF); break;
        case "i8": o.addProperty("value", mem.getByte(p)); break;
        case "u16": o.addProperty("value", mem.getShort(p) & 0xFFFF); break;
        case "i16": o.addProperty("value", mem.getShort(p)); break;
        case "u32": { long v = mem.getInt(p) & 0xFFFFFFFFL; o.addProperty("value", v); o.addProperty("hex", String.format("0x%X", v)); break; }
        case "i32": o.addProperty("value", mem.getInt(p)); break;
        case "u64": o.addProperty("value", Long.toUnsignedString(mem.getLong(p))); break;
        case "f32": o.addProperty("value", Float.intBitsToFloat(mem.getInt(p))); break;
        case "f64": o.addProperty("value", Double.longBitsToDouble(mem.getLong(p))); break;
        default: {
          long v = size == 8 ? mem.getLong(p) : mem.getInt(p) & 0xFFFFFFFFL;
          o.addProperty("value", String.format("0x%08X", v));
          Address t = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v);
          if (mem.contains(t)) {
            String n = nameAt(t);
            Function f = currentProgram.getFunctionManager().getFunctionContaining(t);
            if (n != null) o.addProperty("name", n);
            else if (f != null) o.addProperty("name", f.getName(true) + "+0x" + Long.toHexString(t.subtract(f.getEntryPoint())));
          }
        }
      }
      r.add(o);
    }
    return r;
  }

  /** {at} - a function without its C: signature, size, comment, callers, callees, the strings and globals it uses */
  JsonElement summary(JsonObject a) throws Exception {
    Function f = func(a);
    JsonObject o = funcBrief(f);
    o.addProperty("signature", f.getSignature().getPrototypeString(true));
    o.addProperty("convention", f.getCallingConventionName());
    String plate = currentProgram.getListing().getComment(CommentType.PLATE, f.getEntryPoint());
    if (plate != null) o.addProperty("comment", plate);
    JsonArray callers = new JsonArray(), callees = new JsonArray(), strings = new JsonArray(), globals = new JsonArray();
    List<Function> cs = new ArrayList<>(f.getCallingFunctions(TaskMonitor.DUMMY));
    cs.sort(Comparator.comparing(Function::getEntryPoint));
    for (Function g : cs) callers.add(g.getName(true) + " @" + h(g.getEntryPoint()));
    List<Function> ce = new ArrayList<>(f.getCalledFunctions(TaskMonitor.DUMMY));
    ce.sort(Comparator.comparing(Function::getEntryPoint));
    for (Function g : ce) callees.add(g.getName(true) + " @" + h(g.getEntryPoint()));
    // the data it touches, once per data item (a field of a struct, an element: the item), read (R) / written (W)
    LinkedHashMap<Address, String> marks = new LinkedHashMap<>();
    Map<Address, Data> items = new HashMap<>();
    ReferenceManager rm = currentProgram.getReferenceManager();
    for (Address from : rm.getReferenceSourceIterator(f.getBody(), true)) {
      for (Reference ref : rm.getReferencesFrom(from)) {
        Address t = ref.getToAddress();
        RefType rt = ref.getReferenceType();
        if (!t.isMemoryAddress() || rt.isFlow()) continue;
        if (currentProgram.getFunctionManager().getFunctionAt(t) != null) continue;
        Data d = currentProgram.getListing().getDataContaining(t);
        if (d != null && d.isDefined()) t = d.getAddress();
        else d = null;
        MemoryBlock b = currentProgram.getMemory().getBlock(t);
        if (d == null && b != null && b.isExecute() && currentProgram.getListing().getInstructionAt(t) != null) continue; // code
        String m = marks.getOrDefault(t, "");
        if (rt.isRead() && !m.contains("R")) m += "R";
        if (rt.isWrite() && !m.contains("W")) m += "W";
        marks.put(t, m);
        items.put(t, d);
      }
    }
    int cap = limit(a, "limit", 80), total = 0;
    for (Map.Entry<Address, String> e : marks.entrySet()) {
      Address t = e.getKey();
      Data d = items.get(t);
      if (total++ >= cap) continue;
      if (d != null && d.hasStringValue()) {
        strings.add(h(t) + " \"" + d.getValue() + "\"");
      }
      else {
        String n = nameAt(t);
        String rw = e.getValue().isEmpty() ? "addr" : e.getValue();
        globals.add(rw + " " + h(t) + (n != null ? " " + n : "") + (d != null ? " : " + d.getDataType().getDisplayName() : ""));
      }
    }
    if (total > cap) o.addProperty("truncated", "strings+globals: " + cap + " of " + total + " shown (limit)");
    o.add("callers", callers);
    o.add("callees", callees);
    o.add("strings", strings);
    o.add("globals", globals);
    return o;
  }

  /** {struct, offset, type, name, comment?, size?} - one field of a structure, created (size bytes) if missing and
   *  grown to fit; what was at those bytes is replaced. The whole struct goes to the journal (_types.h) as C. */
  JsonElement structField(JsonObject a) throws Exception {
    String sname = str(a, "struct", "");
    if (sname.isBlank()) throw new IllegalArgumentException("missing struct");
    int off = num(a, "offset", -1);
    if (off < 0) throw new IllegalArgumentException("offset must be >= 0");
    String tname = str(a, "type", "");
    String fname = str(a, "name", "");
    if (fname.isBlank()) throw new IllegalArgumentException("missing name");
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    importTypesIn(tname);
    DataType ft = new DataTypeParser(dtm, dtm, picker, DataTypeParser.AllowedDataTypes.ALL).parse(tname);
    int flen = ft.getLength();
    if (flen <= 0) throw new IllegalArgumentException("type '" + tname + "' has no fixed size");
    Structure s;
    DataType found = pick(sname);
    // its size before (-1: none yet, or a placeholder): another size after - a parameter of it by value may move
    int sizeBefore = found instanceof Structure st0 && !st0.isNotYetDefined() ? st0.getLength() : -1;
    if (found instanceof Structure st) s = st;
    else if (found != null) throw new IllegalArgumentException("'" + sname + "' is a " + found.getClass().getSimpleName() + ", not a struct");
    else {
      int size = Math.max(num(a, "size", 0), off + flen);
      s = (Structure) dtm.resolve(new StructureDataType(CategoryPath.ROOT, sname, size, dtm), DataTypeConflictHandler.DEFAULT_HANDLER);
    }
    // an empty placeholder (rt sig's /rt_auto types, length "1" while not yet defined) is given its size outright
    if (s.isNotYetDefined()) s.setLength(Math.max(num(a, "size", 0), off + flen));
    // a placeholder rt sig made, now with fields: the journal declares it at the root, so it lives there here too
    if (s.getCategoryPath().getPath().equals("/rt_auto")) s.setCategoryPath(CategoryPath.ROOT);
    if (s.getLength() < off + flen) s.growStructure(off + flen - s.getLength());
    s.replaceAtOffset(off, ft, flen, fname, str(a, "comment", null));
    if (s.getLength() != sizeBefore) {
      reqKeepsRegs = false;
      regCache.clear();
      killCache.clear();
    }
    if (journal != null) journalLine(journalSibling("_types.h"), null, structC(s));
    JsonObject r = new JsonObject();
    r.addProperty("struct", s.getPathName());
    r.addProperty("size", s.getLength());
    r.addProperty("c", structC(s));
    return r;
  }

  /** a structure as C the declare op reads back: gaps as char arrays, the fields at their offsets */
  String structC(Structure s) {
    StringBuilder b = new StringBuilder("struct ").append(s.getName()).append(" {\n");
    int at = 0;
    for (DataTypeComponent c : s.getDefinedComponents()) {
      if (c.getOffset() > at) b.append(String.format("  char _pad_%X[%d];\n", at, c.getOffset() - at));
      DataType t = c.getDataType();
      String name = c.getFieldName() != null ? c.getFieldName() : String.format("field_0x%X", c.getOffset());
      // a vtable type rt vtbltype made exists only after the signatures replay: void * here, vtbltype sets it again
      if (t instanceof Pointer vp && vp.getDataType() != null && vp.getDataType().getCategoryPath().getPath().equals("/rt_vtbl")) {
        b.append(String.format("  void * %s; // +0x%X rt vtbltype: %s\n", name, c.getOffset(), vp.getDataType().getName()));
        at = c.getOffset() + c.getLength();
        continue;
      }
      // a pointer to an array: Ghidra's C parser drops the pointer of int (*p)[3], so declare takes the exact type
      b.append(String.format("  %s; // +0x%X%s\n", declC(t, name), c.getOffset(),
          pointsToArray(t) ? " type: " + t.getDisplayName() : ""));
      at = c.getOffset() + c.getLength();
    }
    if (s.getLength() > at) b.append(String.format("  char _pad_%X[%d];\n", at, s.getLength() - at));
    return b.append("};").toString();
  }

  /** a C declaration of `d` with type t: every array dimension after the name (int m[2][3]), a pointer to an array
   *  in parentheses (int (*p)[3], int (*a[4])[3]); other types by their display name */
  static String declC(DataType t, String d) {
    if (t instanceof Array arr) return declC(arr.getDataType(), d + "[" + arr.getNumElements() + "]");
    if (t instanceof Pointer p && hasArray(p.getDataType()))
      return declC(p.getDataType(), p.getDataType() instanceof Array ? "(*" + d + ")" : "*" + d);
    return (t instanceof Structure ? "struct " + t.getName() : t.getDisplayName()) + " " + d;
  }

  static boolean pointsToArray(DataType t) {
    if (t instanceof Array arr) return pointsToArray(arr.getDataType());
    return t instanceof Pointer p && hasArray(p.getDataType());
  }

  static boolean hasArray(DataType t) {
    return t instanceof Array || (t instanceof Pointer p && hasArray(p.getDataType()));
  }

  /** {at, type: "float[4]", "MyStruct *", "dword"} */
  JsonElement setType(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    importTypesIn(str(a, "type", ""));
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    DataType dt = new DataTypeParser(dtm, dtm, picker, DataTypeParser.AllowedDataTypes.ALL).parse(str(a, "type", ""));
    DataUtilities.createData(currentProgram, x, dt, -1, DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
    if (journal != null) journalLine(journalSibling("_data.csv"), "address,type", h(x) + "," + csv(str(a, "type", "")));
    return data(a);
  }

  /** {at, name?} - disassemble and create a function */
  JsonElement makeFunction(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    if (currentProgram.getListing().getInstructionAt(x) == null) new DisassembleCommand(x, null, true).applyTo(currentProgram);
    if (currentProgram.getFunctionManager().getFunctionAt(x) == null) {
      CreateFunctionCmd cmd = new CreateFunctionCmd(x);
      if (!cmd.applyTo(currentProgram)) throw new RuntimeException("can't create function: " + cmd.getStatusMsg());
      made(x);
    }
    if (a.has("name") && !str(a, "name", "").isBlank()) { a.addProperty("kind", "func"); return rename(a); }
    log(x, "func", "", ""); // an unnamed function: rt apply recreates it (mkfunc)
    return addrInfo(x);
  }

  /** {at (a vtable), name} - the type <name>Vtbl (category /rt_vtbl): one field per slot, a pointer to the slot
   *  function's own signature with its calling convention (a C declaration cannot say __thiscall); and <name>, the
   *  class, given that vtable pointer as its first field (made if missing). rt icalls then proves a call through an
   *  object of type <name> * like a COM method. Journaled with the signatures (replayed after them) */
  JsonElement vtblType(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    String name = str(a, "name", "");
    if (!name.matches("[A-Za-z_][A-Za-z0-9_]*")) throw new IllegalArgumentException("vtbltype: a C name for the class");
    DataTypeManager dtm = currentProgram.getDataTypeManager();
    CategoryPath cat = new CategoryPath("/rt_vtbl");
    JsonArray slots = vtable(a).getAsJsonArray();
    if (slots.size() == 0) throw new IllegalArgumentException("vtbltype: no vtable at " + h(x));
    StructureDataType vs = new StructureDataType(cat, name + "Vtbl", 0, dtm);
    Set<String> used = new HashSet<>();
    for (JsonElement e : slots) {
      JsonObject s = e.getAsJsonObject();
      Function f = currentProgram.getFunctionManager().getFunctionAt(addr(s, "target"));
      String field = (f == null ? "slot" : f.getName()).replaceAll("\\W", "_");
      if (!used.add(field)) field = field + "_" + s.get("slot").getAsInt();
      DataType ft = DataType.DEFAULT;
      if (f != null) {
        FunctionDefinitionDataType fd = new FunctionDefinitionDataType(f, false);
        fd.setCallingConvention(baseConv(fd.getCallingConventionName()));  // a type keeps the standard name
        fd.setNameAndCategory(cat, name + "_" + field);
        ft = dtm.addDataType(fd, DataTypeConflictHandler.REPLACE_HANDLER);
      }
      // the comment names the slot's function by address: icalls finds the class of a method's own this by it
      vs.add(new PointerDataType(ft, dtm), 4, field, f == null ? null : h(f.getEntryPoint()) + " " + f.getName(true));
    }
    DataType vt = dtm.addDataType(vs, DataTypeConflictHandler.REPLACE_HANDLER);
    List<DataType> found = new ArrayList<>();
    dtm.findDataTypes(name, found);
    Structure cls = null;
    for (DataType d : found) if (d instanceof Structure st && !d.getCategoryPath().equals(cat)) cls = st;
    if (cls == null) {
      StructureDataType n = new StructureDataType(CategoryPath.ROOT, name, 0, dtm);
      n.add(new PointerDataType(vt, dtm), 4, "vtbl", null);
      cls = (Structure) dtm.addDataType(n, DataTypeConflictHandler.REPLACE_HANDLER);
    }
    else if (cls.getLength() >= 4) cls.replaceAtOffset(0, new PointerDataType(vt, dtm), 4, "vtbl", null);
    else cls.insertAtOffset(0, new PointerDataType(vt, dtm), 4, "vtbl", null);
    if (journal != null) journalLine(journalSibling("_signatures.csv"), "address,function,prototype", h(x) + ",vtbltype," + csv(name));
    JsonObject o = new JsonObject();
    o.addProperty("vtable", h(x)); o.addProperty("type", vt.getPathName()); o.addProperty("class", cls.getPathName());
    o.addProperty("slots", slots.size());
    return o;
  }

  /** {at} - disassemble from an address without making a function: code no flow reaches (cleanup after a call that
   *  does not return, helpers nothing calls) - its address fields become references */
  JsonElement code(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    Listing l = currentProgram.getListing();
    if (l.getDefinedDataContaining(x) != null) throw new IllegalArgumentException("code: data at " + h(x));
    int n = 0;
    if (l.getInstructionAt(x) == null) {
      DisassembleCommand cmd = new DisassembleCommand(x, null, true);
      cmd.applyTo(currentProgram);
      AddressSetView done = cmd.getDisassembledAddressSet();
      if (done == null || done.isEmpty()) throw new RuntimeException("code: nothing disassembled at " + h(x));
      for (Instruction i : l.getInstructions(done, true)) n++;
    }
    log(x, "code", "", "");
    JsonObject o = addrInfo(x);
    o.addProperty("instructions", n);
    return o;
  }

  boolean reopenDecompilers;

  /** a decompiler process takes the compiler specification when it opens the program: a new extension (a call
   *  fixup) reaches only decompilers opened after it */
  void reopenDecompilers() {
    reopenDecompilers = false;
    decomp.closeProgram();
    decomp.openProgram(currentProgram);
    if (decompHigh != null) { decompHigh.dispose(); decompHigh = null; }
    // the pools' decompilers live in their worker threads: new threads make new ones
    if (abiWorkers != null) { abiWorkers.shutdown(); abiWorkers = null; }
    synchronized (abiPool) { for (DecompInterface di : abiPool) di.dispose(); abiPool.clear(); }
  }

  /** {at, name, body?, clear?} - the decompiler replaces every call of the function by p-code (a call fixup): the
   *  compiler specification's own (EH_prolog3, alloca_probe ...) by name, or with body one installed in the program
   *  as a specification extension (`<callfixup name>` with that p-code), for helpers no prototype describes - _ftol2
   *  takes ST0 and pops the x87 stack. clear: no fixup. Journaled as address,fixup,name,body */
  JsonElement fixup(JsonObject a) throws Exception {
    Function f = func(a);
    boolean clear = a.has("clear") && a.get("clear").getAsBoolean();
    String name = clear ? "" : str(a, "name", "");
    String body = a.has("body") && !a.get("body").isJsonNull() ? a.get("body").getAsString() : "";
    if (!clear && !name.matches("[A-Za-z_][A-Za-z0-9_]*")) throw new IllegalArgumentException("fixup: a name [A-Za-z_][A-Za-z0-9_]*");
    PcodeInjectLibrary lib = currentProgram.getCompilerSpec().getPcodeInjectLibrary();
    if (!clear && !body.isEmpty()) {
      String xml = "<callfixup name=\"" + name + "\">\n  <pcode>\n    <body><![CDATA[\n" + body + "\n    ]]></body>\n  </pcode>\n</callfixup>";
      String have = SpecExtension.getCompilerSpecExtension(currentProgram, SpecExtension.Type.CALL_FIXUP, name);
      if (have == null || !have.strip().equals(xml.strip())) {
        new SpecExtension(currentProgram).addReplaceCompilerSpecExtension(xml, monitor);
        lib = currentProgram.getCompilerSpec().getPcodeInjectLibrary();
        reopenDecompilers = true;
      }
    }
    if (!clear && lib.getPayload(InjectPayload.CALLFIXUP_TYPE, name) == null)
      throw new IllegalArgumentException("fixup: no call fixup '" + name + "' (give its p-code as body)");
    f.setCallFixup(clear ? null : name);
    flushDecompilers();
    if (reopenDecompilers) reopenDecompilers();
    log(f.getEntryPoint(), "fixup", name, body);
    JsonObject o = new JsonObject();
    o.addProperty("function", f.getName(true));
    o.addProperty("fixup", clear ? null : name);
    return o;
  }

  static final Pattern KEEP_MODEL = Pattern.compile("(.*)_rt_keep(?:_[A-Z0-9]+)+");
  static final Pattern KEEP_CONV = Pattern.compile("\\b(__[a-z]+)_rt_keep(?:_[A-Z0-9]+)+\\b");

  /** the standard convention a keepregs model is made from (__cdecl_rt_keep_EDX -> __cdecl): what C text, the
   *  header and the checks for __thiscall/__stdcall/__cdecl see */
  static String baseConv(String cc) {
    if (cc == null) return null;
    java.util.regex.Matcher m = KEEP_MODEL.matcher(cc);
    return m.matches() ? m.group(1) : cc;
  }

  /** {} - per function the registers it writes on some path and does not restore, callees included (the analysis
   *  abi uses: an indirect or external call clobbers EAX ECX EDX), its convention, whether it has a register
   *  prototype, and its direct call sites. Only functions that keep ECX or EDX */
  JsonElement kills(JsonObject a) throws Exception {
    JsonArray r = new JsonArray();
    ReferenceManager rm = currentProgram.getReferenceManager();
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (f.isExternal() || f.isThunk()) continue;
      Set<String> k = killsOf(f, 0);
      if (k.contains("ECX") && k.contains("EDX")) continue;
      int sites = 0;
      for (Reference x : rm.getReferencesTo(f.getEntryPoint())) if (x.getReferenceType().isCall()) sites++;
      JsonObject o = new JsonObject();
      o.addProperty("entry", h(f.getEntryPoint()));
      o.addProperty("name", f.getName(true));
      o.addProperty("convention", f.getCallingConventionName());
      o.addProperty("custom", f.hasCustomVariableStorage());
      JsonArray ks = new JsonArray();
      for (String s : new TreeSet<>(k)) ks.add(s);
      o.add("kills", ks);
      o.addProperty("sites", sites);
      r.add(o);
    }
    return r;
  }

  /** {at, regs: "ECX EDX", dry?, clear?} - the function keeps these registers (it never writes them, or restores
   *  them): its calls stop clobbering them in the decompiler. Every prototype model takes ECX and EDX as killed
   *  by a call; MSVC's LTCG gives many functions conventions that leave them alone. The function's own convention
   *  (the default one for a register prototype) with the registers moved to unaffected, installed in the program
   *  as a specification extension named <convention>_rt_keep_ECX_EDX; the storage of a register prototype stays.
   *  dry: only the model's XML. clear: back to the base convention. Journaled as address,keepregs,<regs> */
  JsonElement keepRegs(JsonObject a) throws Exception {
    Function f = func(a);
    boolean clear = a.has("clear") && a.get("clear").getAsBoolean();
    CompilerSpec cs = currentProgram.getCompilerSpec();
    PrototypeModel cur = f.getCallingConvention();
    if (cur == null) cur = cs.getDefaultCallingConvention();
    java.util.regex.Matcher km = KEEP_MODEL.matcher(cur.getName());
    PrototypeModel base = km.matches() ? cs.getCallingConvention(km.group(1)) : cur;
    if (base == null) throw new IllegalStateException("keepregs: no base model for " + cur.getName());
    TreeSet<String> regs = new TreeSet<>();
    if (!clear) for (String r : str(a, "regs", "").toUpperCase(Locale.ROOT).split("[\\s,]+")) if (!r.isEmpty()) regs.add(r);
    if (!clear && regs.isEmpty()) throw new IllegalArgumentException("keepregs: regs (\"ECX EDX\")");
    for (String r : regs) {
      Register reg = currentProgram.getRegister(r);
      if (reg == null || !reg.isBaseRegister() || reg.getBitLength() != 32 || r.equals("ESP"))
        throw new IllegalArgumentException("keepregs: a 32-bit general register, not " + r);
    }
    boolean user = f.hasCustomVariableStorage();
    String name = clear ? base.getName() : base.getName() + "_rt_keep_" + String.join("_", regs);
    JsonObject o = new JsonObject();
    if (!clear && cs.getCallingConvention(name) == null) {
      String xml = keepModelXml(cspecPrototype(base.getName()), base.getName(), name, regs);
      if (a.has("dry") && a.get("dry").getAsBoolean()) { o.addProperty("xml", xml); return o; }
      new SpecExtension(currentProgram).addReplaceCompilerSpecExtension(xml, monitor);
      reopenDecompilers = true;
      cs = currentProgram.getCompilerSpec();
      if (cs.getCallingConvention(name) == null) throw new IllegalStateException("keepregs: model " + name + " not installed");
    }
    // a model of another name than __thiscall drops the hidden this (Ghidra adds it by that name); making the storage
    // explicit would keep it but turn the function into a register prototype for the header: not for a __thiscall
    if (!user && base.getName().equals(CompilerSpec.CALLING_CONVENTION_thiscall)) {
      if (km.matches()) f.setCallingConvention(base.getName());  // an older model: this back
      if (!clear) throw new IllegalArgumentException("keepregs: a plain __thiscall (its hidden this needs the name) - give it "
          + "a register prototype (this@<ecx>) first");
    }
    int purge = f.getStackPurgeSize();
    f.setCallingConvention(name);
    if (user && !f.hasCustomVariableStorage()) throw new IllegalStateException("keepregs: the register prototype was lost");
    if (purge != Function.UNKNOWN_STACK_DEPTH_CHANGE && f.getStackPurgeSize() != purge) f.setStackPurgeSize(purge);
    flushDecompilers();
    if (reopenDecompilers) reopenDecompilers();
    log(f.getEntryPoint(), "keepregs", String.join(" ", regs), "");
    o.addProperty("function", f.getName(true));
    o.addProperty("convention", name);
    o.addProperty("signature", f.getSignature().getPrototypeString(true));
    return o;
  }

  /** a prototype model's text as the program's compiler specification file has it (the extension parser reads
   *  that form, not the decompiler's encoding) */
  String cspecPrototype(String model) throws Exception {
    ghidra.program.model.lang.LanguageDescription ld = currentProgram.getLanguage().getLanguageDescription();
    for (ghidra.program.model.lang.CompilerSpecDescription d : ld.getCompatibleCompilerSpecDescriptions())
      if (d.getCompilerSpecID().equals(currentProgram.getCompilerSpec().getCompilerSpecID())
          && d instanceof ghidra.app.plugin.processors.sleigh.SleighCompilerSpecDescription sd) {
        String text;
        try (InputStream in = sd.getFile().getInputStream()) { text = new String(in.readAllBytes(), StandardCharsets.UTF_8); }
        java.util.regex.Matcher m = Pattern.compile("<prototype\\s+name=\"" + Pattern.quote(model) + "\".*?</prototype>",
            Pattern.DOTALL).matcher(text);
        if (m.find()) return m.group();
      }
    throw new IllegalStateException("keepregs: model " + model + " not in the compiler specification file");
  }

  /** the base model as a new one: renamed, the kept registers out of killedbycall/likelytrash and into unaffected */
  static String keepModelXml(String xml, String baseName, String name, Collection<String> keep) {
    xml = xml.replaceFirst("name=\"" + Pattern.quote(baseName) + "\"", "name=\"" + java.util.regex.Matcher.quoteReplacement(name) + "\"");
    StringBuilder add = new StringBuilder();
    for (String r : keep) {
      Pattern one = Pattern.compile("\\s*<register name=\"" + r + "\"/>");
      for (String list : new String[] { "killedbycall", "likelytrash" }) {
        java.util.regex.Matcher m = Pattern.compile("<" + list + ">(.*?)</" + list + ">", Pattern.DOTALL).matcher(xml);
        if (m.find()) xml = xml.substring(0, m.start(1)) + one.matcher(m.group(1)).replaceAll("") + xml.substring(m.end(1));
      }
      add.append("\n        <register name=\"").append(r).append("\"/>");
    }
    // a list left empty goes: the parser wants entries in it
    xml = xml.replaceAll("<(killedbycall|likelytrash)>\\s*</\\1>", "");
    return xml.replaceFirst("<unaffected>", "<unaffected>" + java.util.regex.Matcher.quoteReplacement(add.toString()));
  }

  // ---------- calling conventions read from the code (abi) ----------
  DecompInterface decompHigh;  // a second decompiler with the syntax tree: data flow, not C

  DecompInterface decompHigh() {
    if (decompHigh != null) return decompHigh;
    decompHigh = new DecompInterface();
    DecompileOptions opts = new DecompileOptions();
    opts.grabFromProgram(currentProgram);
    decompHigh.setOptions(opts);
    decompHigh.toggleCCode(false);
    decompHigh.toggleSyntaxTree(true);
    decompHigh.setSimplificationStyle("decompile");
    decompHigh.openProgram(currentProgram);
    return decompHigh;
  }

  static final List<String> ABI_REGS = List.of("ECX", "EDX", "EAX", "ESI", "EDI", "EBX", "EBP");

  /** does code read EAX right after the call at site (before writing it or leaving the block)? 1 yes, 0 no, -1 unknown */
  int readsEaxAfter(Address site) {
    Listing l = currentProgram.getListing();
    Instruction i = l.getInstructionAt(site);
    for (int k = 0; i != null && k < 8; k++) {
      i = i.getNext();
      if (i == null) return -1;
      boolean read = false, wrote = false;
      for (Object o : i.getInputObjects())
        if (o instanceof Register && ((Register) o).getBaseRegister().getName().equals("EAX")) read = true;
      for (Object o : i.getResultObjects())
        if (o instanceof Register && ((Register) o).getBaseRegister().getName().equals("EAX")) wrote = true;
      String m = i.getMnemonicString();
      if (read && wrote && (m.equals("XOR") || m.equals("SUB"))
          && i.getNumOperands() == 2 && i.getDefaultOperandRepresentation(0).equals(i.getDefaultOperandRepresentation(1)))
        return 0;  // XOR EAX,EAX: a write
      if (read) return 1;
      if (wrote) return 0;
      if (i.getFlowType().isJump() || i.getFlowType().isCall() || i.getFlowType().isTerminal()) return -1;
    }
    return -1;
  }

  /** a function's calling convention as its code shows it: input registers and stack slots (the decompiler's data
   *  flow), the stack purge (RET N), whether callers use EAX after calling it; and a prototype built from that */
  final Map<Address, JsonObject> regCache = new HashMap<>();  // regsOf: kept until a write; whole answers only
  final Set<Address> abiBusy = new HashSet<>();                // the call chain being looked at (recursion)
  // an answer that skipped a callee (one in abiBusy - recursion - or past REG_DEPTH) lacks what that callee reads:
  // kept only while the outermost regsOf runs (with what it skipped), asked again after it
  final Map<Address, JsonObject> regCutCache = new HashMap<>();
  final Map<Address, Set<Address>> regCutOf = new HashMap<>();
  Set<Address> regCut = new HashSet<>();  // the callees skipped by the answer being built (NO_ADDRESS: the depth)
  static final int REG_DEPTH = 64;        // the call chain looked down; deeper callees skipped (a cut answer)

  /** registers read (base name -> size read) and written by one instruction; a call reads what its callee reads
   *  (abi of the callee, looked at once) and clobbers EAX/ECX/EDX, a jump to another function's entry (a tail call)
   *  reads what it reads; PUSH of a register the function also pops is a save, not a read; XOR/SUB r,r writes only */
  void regUse(Instruction i, Set<String> popped, int timeout, int depth, Map<String, Integer> reads, Set<String> writes,
              Map<String, String> via) {
    if (isNop(i)) return;
    for (Object x : i.getInputObjects())
      if (x instanceof Register) {
        Register r = (Register) x;
        String b = r.getBaseRegister().getName();
        if (ABI_REGS.contains(b)) reads.merge(b, Math.max(1, r.getMinimumByteSize()), Math::max);
      }
    for (Object x : i.getResultObjects())
      if (x instanceof Register) {
        String b = ((Register) x).getBaseRegister().getName();
        if (ABI_REGS.contains(b)) writes.add(b);
      }
    String m = i.getMnemonicString();
    if (m.equals("PUSH") && i.getNumOperands() == 1 && i.getOpObjects(0).length == 1 && i.getOpObjects(0)[0] instanceof Register) {
      String b = ((Register) i.getOpObjects(0)[0]).getBaseRegister().getName();
      if (popped.contains(b)) reads.remove(b);
    }
    if ((m.equals("XOR") || m.equals("SUB")) && i.getNumOperands() == 2
        && i.getDefaultOperandRepresentation(0).equals(i.getDefaultOperandRepresentation(1)))
      reads.clear();
    // OR r,-1 / AND r,0: the result does not depend on r
    java.util.regex.Matcher wo = WRITE_ONLY.matcher(i.toString());
    if (wo.matches()) {
      Register r = currentProgram.getRegister(wo.group(1) != null ? wo.group(1) : wo.group(2));
      if (r != null) reads.remove(r.getBaseRegister().getName());
    }
    boolean call = i.getFlowType().isCall();
    if (call || i.getFlowType().isJump()) {
      for (Address to : i.getFlows()) {
        Function g = currentProgram.getFunctionManager().getFunctionAt(to);
        if (g == null || (!call && g.getBody().contains(i.getAddress()))) continue;  // a jump within its own body
        if (depth >= REG_DEPTH) { regCut.add(Address.NO_ADDRESS); continue; }
        if (abiBusy.contains(g.getEntryPoint())) { regCut.add(g.getEntryPoint()); continue; }
        JsonObject ga = regsOf(g, depth + 1);
        if (!ga.has("input_registers")) continue;
        for (JsonElement e : ga.getAsJsonArray("input_registers")) {
          String[] s = e.getAsString().split(":");
          if (reads.putIfAbsent(s[0], s.length > 1 ? Integer.parseInt(s[1]) : 4) == null) via.put(s[0], g.getName(true));
        }      }
      if (call) writes.addAll(callKills(i, depth + 1));
    }
  }

  static final Pattern WRITE_ONLY = Pattern.compile("^(?:OR (\\w+),0xffffffff|AND (\\w+),0x0)$");
  static final Pattern SPILL_STORE = Pattern.compile("^MOV dword ptr \\[EBP \\+ -0x([0-9a-f]+)\\],(EBX|ESI|EDI)$");

  /** callee-saved registers kept in a frame slot instead of pushed: MOV [EBP-k],REG with a MOV REG,[EBP-k] in the
   *  same body (the store's address -> the register) */
  Map<Address, String> spillSaves(Function f) {
    Map<String, Address> stores = new HashMap<>();
    Set<String> loads = new HashSet<>();
    for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
      String t = i.toString();
      java.util.regex.Matcher s = SPILL_STORE.matcher(t);
      if (s.matches()) stores.putIfAbsent(s.group(2) + ":" + s.group(1), i.getAddress());
      java.util.regex.Matcher ld = SPILL_LOAD.matcher(t);
      if (ld.matches()) loads.add(ld.group(1) + ":" + ld.group(2));
    }
    Map<Address, String> r = new HashMap<>();
    for (Map.Entry<String, Address> e : stores.entrySet())
      if (loads.contains(e.getKey())) r.put(e.getValue(), e.getKey().split(":")[0]);
    return r;
  }

  static final Pattern SPILL_LOAD = Pattern.compile("^MOV (EBX|ESI|EDI),dword ptr \\[EBP \\+ -0x([0-9a-f]+)\\]$");

  static final Pattern NOP_INSN =Pattern.compile("^(?:NOP\\b.*|LEA (\\w+),\\[\\1(?: \\+ 0x0)?\\]|MOV (\\w+),\\2|XCHG (\\w+),\\3)$");

  /** an alignment filler (LEA EBX,[EBX], MOV EDI,EDI, NOP...): reads and writes nothing */
  static boolean isNop(Instruction i) { return NOP_INSN.matcher(i.toString()).matches(); }

  static final Set<String> CALL_KILLS = Set.of("EAX", "ECX", "EDX");  // what a call is taken to clobber, unseen
  static final Pattern STACK_PROBES = Pattern.compile("_*(alloca_probe(_8|_16)?|chkstk)");
  final Map<Address, Set<String>> killCache = new HashMap<>();      // killsOf, every function: kept until a write

  /** the registers a call instruction clobbers: what its callee writes and does not restore, CALL_KILLS for one
   *  not seen (indirect, external). depth: unused (kept for the callers) */
  Set<String> callKills(Instruction call, int depth) {
    Address[] fl = call.getFlows();
    Function g = fl.length == 1 ? currentProgram.getFunctionManager().getFunctionAt(fl[0]) : null;
    return g == null ? CALL_KILLS : killsOf(g, depth);
  }

  /** the registers a function writes on some path and does not restore (PUSH r ... POP r), its callees' included;
   *  the push of the prologue that only makes room for a local (PUSH ECX) restores nothing. depth: unused */
  Set<String> killsOf(Function g, int depth) {
    if (g.isExternal() || g.isThunk()) return CALL_KILLS;
    if (killCache.isEmpty()) killTable();
    Set<String> c = killCache.get(g.getEntryPoint());
    return c != null ? c : CALL_KILLS;
  }

  /** one function's part of the kill analysis: what its own instructions write (with CALL_KILLS for code it reaches
   *  unseen: an indirect call, a computed jump with no target), what it restores, the functions it calls or jumps to */
  record KillScan(Set<String> own, Set<String> restored, List<Function> callees) {}

  KillScan killScan(Function g) {
    Set<Address> reserve = prologueReserve(g, false);  // passed on or room: no save either way
    Set<String> w = new HashSet<>(), pushed = new HashSet<>(), popped = new HashSet<>();
    List<Function> callees = new ArrayList<>();
    Collection<String> spilled = spillSaves(g).values();  // kept in a frame slot and loaded back: restored
    pushed.addAll(spilled);
    popped.addAll(spilled);
    // a save PUSHes the register before anything writes it: PUSHFD; POP EAX; ...; PUSH EAX; POPFD moves flags
    // through EAX - it does not keep EAX
    Set<String> dirty = new HashSet<>();
    FunctionManager fm = currentProgram.getFunctionManager();
    for (Instruction i : currentProgram.getListing().getInstructions(g.getBody(), true)) {
      if (isNop(i)) continue;
      String m = i.getMnemonicString();
      boolean regOp = i.getNumOperands() == 1 && i.getOpObjects(0).length == 1 && i.getOpObjects(0)[0] instanceof Register;
      if (m.equals("PUSH") && regOp && !reserve.contains(i.getAddress()))
        pushed.add(((Register) i.getOpObjects(0)[0]).getBaseRegister().getName());
      for (Object x : i.getResultObjects())
        if (x instanceof Register xr && !pushed.contains(xr.getBaseRegister().getName())) dirty.add(xr.getBaseRegister().getName());
      if (m.equals("POP") && regOp) popped.add(((Register) i.getOpObjects(0)[0]).getBaseRegister().getName());
      if (m.equals("LEAVE")) popped.add("EBP");
      if (i.getFlowType().isCall()) {
        Address[] fl = i.getFlows();
        Function t = fl.length == 1 ? fm.getFunctionAt(fl[0]) : null;
        if (t == null) w.addAll(CALL_KILLS); else callees.add(t);
      }
      else if (i.getFlowType().isJump()) {  // a tail jump out of the body: whatever the target clobbers
        for (Address to : i.getFlows())
          if (!g.getBody().contains(to)) {
            Function t = fm.getFunctionAt(to);
            if (t == null) w.addAll(CALL_KILLS); else callees.add(t);
          }
        // a computed jump the analysis knows no target of (JMP EAX, a tail jump through a pointer): anything
        if (i.getFlowType().isComputed() && i.getFlows().length == 0) w.addAll(CALL_KILLS);
      }
      for (Object x : i.getResultObjects())
        if (x instanceof Register) {
          String b = ((Register) x).getBaseRegister().getName();
          if (ABI_REGS.contains(b)) w.add(b);
        }
    }
    Set<String> restored = new HashSet<>();
    for (String r : pushed) if (popped.contains(r) && (!dirty.contains(r) || spilled.contains(r))) restored.add(r);
    restored.add("ESP");
    return new KillScan(w, restored, callees);
  }

  /** killsOf for every function at once: the least fixpoint of kills(f) = (own(f) + kills of its callees) - what f
   *  restores, so a recursive or mutually recursive call adds nothing it does not already write, and a call chain
   *  of any length is followed. External functions and thunks clobber CALL_KILLS; MSVC's stack probes take the size
   *  in EAX and keep the rest (their PUSH ECX is a save, not room for a local) */
  void killTable() {
    Map<Address, KillScan> scans = new HashMap<>();
    Map<Address, Set<Address>> callers = new HashMap<>();
    Map<Address, Set<String>> k = new HashMap<>();
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      if (f.isExternal() || f.isThunk()) continue;
      if (STACK_PROBES.matcher(f.getName()).matches()) { k.put(f.getEntryPoint(), Set.of("EAX")); continue; }
      KillScan s = killScan(f);
      scans.put(f.getEntryPoint(), s);
      k.put(f.getEntryPoint(), new HashSet<>());
      for (Function t : s.callees()) callers.computeIfAbsent(t.getEntryPoint(), x -> new HashSet<>()).add(f.getEntryPoint());
    }
    Deque<Address> work = new ArrayDeque<>(scans.keySet());
    Set<Address> queued = new HashSet<>(scans.keySet());
    while (!work.isEmpty()) {
      Address a = work.poll();
      queued.remove(a);
      KillScan s = scans.get(a);
      Set<String> w = new HashSet<>(s.own());
      for (Function t : s.callees())
        w.addAll(t.isExternal() || t.isThunk() ? CALL_KILLS : k.getOrDefault(t.getEntryPoint(), CALL_KILLS));
      w.removeAll(s.restored());
      if (w.equals(k.get(a))) continue;
      k.put(a, w);
      for (Address c : callers.getOrDefault(a, Set.of())) if (scans.containsKey(c) && queued.add(c)) work.add(c);
    }
    for (Map.Entry<Address, Set<String>> e : k.entrySet()) killCache.put(e.getKey(), Collections.unmodifiableSet(e.getValue()));
  }

  /** MSVC's PUSH ECX in the prologue (after the frame and the saved registers) makes room for a local - unless the
   *  first call after it takes that slot as a stack argument (PUSH ECX; CALL F(int)): then ECX is passed on, a read
   *  (asked with reads: liveness; without: the kill set, where neither is a save) */
  Set<Address> prologueReserve(Function f, boolean reads) {
    Set<Address> reserve = new HashSet<>();
    Instruction pi = currentProgram.getListing().getInstructionAt(f.getEntryPoint());
    // MSVC's SEH frame first: PUSH -1; PUSH handler; MOV EAX,FS:[0]; PUSH EAX; MOV FS:[0],ESP
    boolean seh = pi != null && pi.toString().equals("PUSH -0x1");
    for (int k = 0; pi != null && k < (seh ? 12 : 8) && f.getBody().contains(pi.getAddress()); k++, pi = pi.getNext()) {
      String t = pi.toString();
      if (t.equals("PUSH ECX")) { if (!reads || !passedOn(pi, f)) reserve.add(pi.getAddress()); }
      else if (!t.matches("PUSH E(BP|BX|SI|DI)|MOV EBP,ESP|(AND|SUB) ESP,0x[0-9a-f]+")
               && !(seh && t.matches("PUSH -0x1|PUSH 0x[0-9a-f]+|MOV EAX,FS:\\[0x0\\]|PUSH EAX|MOV dword ptr FS:\\[0x0\\],ESP")))
        break;
    }
    return reserve;
  }

  /** PUSH ECX anywhere as room for a local: the pushed slot is overwritten (FSTP float ptr [ESP], MOV dword ptr
   *  [ESP],EAX) before anything reads the stack, calls or jumps - so the ECX it held was never used */
  boolean roomPush(Instruction push, Function f) {
    if (!push.toString().equals("PUSH ECX")) return false;
    Instruction i = push.getNext();
    for (int k = 0; i != null && k < 64 && f.getBody().contains(i.getAddress()); k++, i = i.getNext()) {
      String t = i.toString();
      if (t.matches("(FSTP|FST|FISTP|FIST|MOV) [a-z]+ ptr \\[ESP\\](,.*)?")) return true;
      // the slot itself ([ESP]..[ESP+3]) read first, or the stack moved: no proof; the arguments above it are fine
      if (t.matches(".*\\[ESP( \\+ 0x[1-3])?\\].*") || i.getFlowType().isCall() || i.getFlowType().isJump()
          || i.getFlowType().isTerminal() || writesSp(i))
        return false;
    }
    return false;
  }

  /** does the first direct call on the straight path after push take the pushed word as an argument? Known only
   *  from the callee's signature (its stack parameters); anything else that moves ESP or leaves the path: no */
  boolean passedOn(Instruction push, Function f) {
    int above = 0;  // words pushed after it
    Instruction i = push.getNext();
    for (int k = 0; i != null && k < 64 && f.getBody().contains(i.getAddress()); k++, i = i.getNext()) {
      String m = i.getMnemonicString();
      if (i.getFlowType().isCall()) {
        Address[] to = i.getFlows();
        Function g = to.length == 1 ? currentProgram.getFunctionManager().getFunctionAt(to[0]) : null;
        if (g == null || g.getSignatureSource() == SourceType.DEFAULT) return false;
        int words = 0;
        for (Parameter p : g.getParameters())
          if (p.isStackVariable()) words = Math.max(words, (p.getStackOffset() - 4 + p.getLength() + 3) / 4);
        return words > above;
      }
      if (m.equals("PUSH")) above++;
      else if (m.equals("POP")) { if (--above < 0) return false; }
      else if (writesSp(i) || i.getFlowType().isJump() || i.getFlowType().isTerminal()) return false;
    }
    return false;
  }

  /** the registers live at the function's entry: read on some path before written (block liveness to a fixpoint) */
  Map<String, Integer> liveIn(Function f, int timeout, int depth, Map<String, String> via) throws Exception {
    Listing l = currentProgram.getListing();
    Set<String> popped = new HashSet<>();
    boolean returns = false;
    for (Instruction i : l.getInstructions(f.getBody(), true)) {
      String m = i.getMnemonicString();
      if (m.equals("LEAVE")) popped.add("EBP");
      if (m.equals("POP") && i.getNumOperands() == 1 && i.getOpObjects(0).length == 1 && i.getOpObjects(0)[0] instanceof Register)
        popped.add(((Register) i.getOpObjects(0)[0]).getBaseRegister().getName());
      if (m.equals("RET")) returns = true;
      if (i.getFlowType().isJump())  // a tail jump returns through its target
        for (Address to : i.getFlows()) if (!f.getBody().contains(to)) returns = true;
    }
    // a function that never returns pops nothing back: its prologue's PUSH EBP/EBX/ESI/EDI are saves all the same
    if (!returns || f.hasNoReturn()) popped.addAll(CALLEE_SAVED);
    // a PUSH of a register the function pops is a save - its first one; a later PUSH of it passes the value on
    // (PUSH ECX room for a local ... PUSH ECX an argument ... POP ECX: the one POP pairs with the first PUSH)
    Map<String, Address> firstPush = new HashMap<>();
    for (Instruction i : l.getInstructions(f.getBody(), true))
      if (i.getMnemonicString().equals("PUSH") && i.getNumOperands() == 1 && i.getOpObjects(0).length == 1
          && i.getOpObjects(0)[0] instanceof Register r)
        firstPush.putIfAbsent(r.getBaseRegister().getName(), i.getAddress());
    Set<Address> reserve = prologueReserve(f, true);  // PUSH ECX making room for a local: not a read
    Map<Address, String> spill = spillSaves(f);  // MOV [EBP-k],EDI ... MOV EDI,[EBP-k]: a save, not a read
    BasicBlockModel bbm = new BasicBlockModel(currentProgram);
    Map<Address, Map<String, Integer>> use = new HashMap<>();
    Map<Address, Set<String>> def = new HashMap<>();
    Map<Address, List<Address>> succ = new HashMap<>();
    Map<String, String> viaAll = new HashMap<>();
    CodeBlockIterator it = bbm.getCodeBlocksContaining(f.getBody(), TaskMonitor.DUMMY);
    while (it.hasNext()) {
      CodeBlock b = it.next();
      Address k = b.getFirstStartAddress();
      Map<String, Integer> u = new HashMap<>();
      Set<String> d = new HashSet<>();
      for (Instruction i : l.getInstructions(b, true)) {
        Map<String, Integer> reads = new HashMap<>();
        Set<String> writes = new HashSet<>();
        Map<String, String> v = new HashMap<>();
        regUse(i, popped, timeout, depth, reads, writes, v);
        if (i.getMnemonicString().equals("PUSH") && i.getNumOperands() == 1 && i.getOpObjects(0).length == 1
            && i.getOpObjects(0)[0] instanceof Register pr) {
          String pb = pr.getBaseRegister().getName();
          if (popped.contains(pb) && ABI_REGS.contains(pb) && !i.getAddress().equals(firstPush.get(pb))) reads.merge(pb, 4, Math::max);
        }
        if (reserve.contains(i.getAddress()) || roomPush(i, f)) reads.remove("ECX");
        if (spill.containsKey(i.getAddress())) reads.remove(spill.get(i.getAddress()));
        for (Map.Entry<String, Integer> e : reads.entrySet())
          if (!d.contains(e.getKey())) {
            u.merge(e.getKey(), e.getValue(), Math::max);
            if (v.containsKey(e.getKey())) viaAll.putIfAbsent(e.getKey(), v.get(e.getKey()));
          }
        d.addAll(writes);
      }
      use.put(k, u);
      def.put(k, d);
      List<Address> s = new ArrayList<>();
      CodeBlockReferenceIterator di = b.getDestinations(TaskMonitor.DUMMY);
      while (di.hasNext()) {
        CodeBlockReference ref = di.next();
        if (ref.getFlowType().isCall()) continue;
        if (f.getBody().contains(ref.getDestinationAddress())) s.add(ref.getDestinationBlock().getFirstStartAddress());
      }
      succ.put(k, s);
    }
    Map<Address, Map<String, Integer>> in = new HashMap<>();
    for (Address k : use.keySet()) in.put(k, new HashMap<>(use.get(k)));
    for (boolean changed = true; changed; ) {
      changed = false;
      for (Address k : use.keySet()) {
        Map<String, Integer> cur = in.get(k);
        for (Address s : succ.get(k)) {
          Map<String, Integer> si = in.get(s);
          if (si == null) continue;
          for (Map.Entry<String, Integer> e : si.entrySet())
            if (!def.get(k).contains(e.getKey()) && !cur.containsKey(e.getKey())) { cur.put(e.getKey(), e.getValue()); changed = true; }
        }
      }
    }
    Map<String, Integer> r = in.getOrDefault(f.getEntryPoint(), new HashMap<>());
    for (String b : r.keySet()) if (viaAll.containsKey(b)) via.put(b, viaAll.get(b));
    return r;
  }

  /** does the caller put a value into base just before the call at site? the size it writes (1 DL, 2 DX, 4 EDX; a
   *  high byte counts 4), -1 unclear (no write found on the straight path before it). A callee-saved register
   *  outlives the calls before it: the path goes on through them. A partial write (MOV DL,..) leaves the rest of the
   *  register as it was: an earlier wider write on the same path makes it that wide (MOV EDX,..; MOV DL,..) */
  int callerSets(Address site, String base) {
    boolean saved = CALLEE_SAVED.contains(base);
    Instruction i = currentProgram.getListing().getInstructionAt(site);
    int part = 0;  // the widest partial write seen so far
    for (int k = 0; i != null && k < (saved ? 40 : 12); k++) {
      i = i.getPrevious();
      if (i == null) break;
      int w = 0;
      for (Object o : i.getResultObjects())
        if (o instanceof Register && ((Register) o).getBaseRegister().getName().equals(base)) {
          Register r = (Register) o;
          w = Math.max(w, r.getOffset() != r.getBaseRegister().getOffset() ? 4 : Math.min(4, Math.max(1, r.getMinimumByteSize())));
        }
      if (w >= 4) return 4;
      part = Math.max(part, w);
      if ((i.getFlowType().isCall() && !saved) || i.getFlowType().isJump() || i.getFlowType().isTerminal()) break;
      boolean joined = false;
      for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(i.getAddress()))
        if (ref.getReferenceType().isFlow()) joined = true;  // a jump lands here: not one straight path
      if (joined) break;
    }
    return part > 0 ? part : -1;
  }

  static final Set<String> CALLEE_SAVED = Set.of("EBX", "ESI", "EDI", "EBP");

  /** the register half of abi (no decompiler: liveness, callers): input_registers, callers_set, doubtful_registers,
   *  unbacked; kept for the bridge's life (callees are asked again and again), dropped by every write. An answer
   *  that skipped a callee is not kept past the outermost call: a function first seen deep in a chain or inside a
   *  recursion would keep a cut answer (no registers it passes on) for every later question */
  JsonObject regsOf(Function f, int depth) {
    Address ep = f.getEntryPoint();
    JsonObject cached = regCache.get(ep);
    if (cached != null) return cached;
    cached = regCutCache.get(ep);
    if (cached != null) { regCut.addAll(regCutOf.get(ep)); return cached; }
    JsonObject o = new JsonObject();
    Set<Address> outer = regCut;
    regCut = new HashSet<>();
    abiBusy.add(ep);
    try {
      Map<String, String> via = new HashMap<>();
      Map<String, Integer> live;
      try { live = liveIn(f, 0, depth, via); }
      catch (Exception e) { o.addProperty("error", "liveness: " + e.getMessage()); return o; }
      List<Address> callSites = new ArrayList<>();
      for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint()))
        if (ref.getReferenceType().isCall() && callSites.size() < 20) callSites.add(ref.getFromAddress());
      Map<String, Integer> regs = new TreeMap<>();
      int unbacked = 0;  // kept registers no caller was seen to set
      JsonObject evidence = new JsonObject();
      JsonArray doubtful = new JsonArray(), narrowed = new JsonArray();
      for (Map.Entry<String, Integer> e : live.entrySet()) {
        String b = e.getKey();
        int set = 0, wrote = 0;  // wrote: the widest write of the callers that set it
        for (Address s : callSites) {
          int w = callerSets(s, b);
          if (w > 0) { set++; wrote = Math.max(wrote, w); }
        }
        evidence.addProperty(b, set + "/" + callSites.size() + (via.containsKey(b) ? " via " + via.get(b) : ""));
        boolean calleeSaved = CALLEE_SAVED.contains(b);
        // a callee-saved register no caller sets right before the call: an uninitialised path (cleanup), not an argument
        if (calleeSaved && !callSites.isEmpty() && set == 0) { doubtful.add(b); continue; }
        if (set == 0 && !callSites.isEmpty()) unbacked++;
        // the callee reads more than every caller writes (PUSH EDX of a bool set in DL): the part the callers give.
        // Not proved: the rest of the register is whatever it held before (no wider write found on the path back,
        // within its limit) - the guess stands, but it keeps abi from high
        regs.put(b, wrote > 0 ? Math.min(e.getValue(), wrote) : e.getValue());
        if (wrote > 0 && wrote < e.getValue()) narrowed.add(b);
      }
      List<String> order = new ArrayList<>(regs.keySet());
      order.sort(Comparator.comparingInt(ABI_REGS::indexOf));
      JsonArray inRegs = new JsonArray();
      for (String r : order) inRegs.add(r + (regs.get(r) < 4 ? ":" + regs.get(r) : ""));
      o.add("input_registers", inRegs);
      o.add("callers_set", evidence);
      if (narrowed.size() > 0) o.add("narrowed_registers", narrowed);
      if (doubtful.size() > 0) o.add("doubtful_registers", doubtful);
      o.addProperty("unbacked", unbacked);
      regCut.remove(ep);  // its own reads are in the answer: a call back to it lacks nothing
      if (regCut.isEmpty()) regCache.put(ep, o);
      else { regCutCache.put(ep, o); regCutOf.put(ep, new HashSet<>(regCut)); }
      return o;
    }
    finally {
      abiBusy.remove(ep);
      outer.addAll(regCut);
      regCut = outer;
      if (abiBusy.isEmpty()) { regCutCache.clear(); regCutOf.clear(); regCut.clear(); }
    }
  }

  /** is there a path from the caller's entry to site on which nothing writes base (a call: what its callee kills)?
   *  The value at site may then be the one the caller was given: transit. Not the caller's liveness - that leaves out
   *  what its callees only pass on themselves, or what abi doubts in them (a callee-saved register no caller sets
   *  right before the call: the callers' own parameter passed on is just that) */
  boolean passedFromEntry(Function caller, Address site, String base) {
    try {
      Listing l = currentProgram.getListing();
      BasicBlockModel bbm = new BasicBlockModel(currentProgram);
      Deque<CodeBlock> todo = new ArrayDeque<>();
      Set<Address> seen = new HashSet<>();
      CodeBlock first = bbm.getFirstCodeBlockContaining(site, TaskMonitor.DUMMY);
      if (first == null) return false;
      todo.add(first);
      for (boolean start = true; !todo.isEmpty(); start = false) {
        CodeBlock b = todo.poll();
        if (!start && !seen.add(b.getFirstStartAddress())) continue;
        boolean written = false;
        for (Instruction i : l.getInstructions(b, true)) {
          if (start && i.getAddress().compareTo(site) >= 0) break;
          for (Object o : i.getResultObjects())
            if (o instanceof Register r && r.getBaseRegister().getName().equals(base)) written = true;
          if (i.getFlowType().isCall() && callKills(i, 0).contains(base)) written = true;
          if (written) break;
        }
        if (written) continue;
        if (b.getFirstStartAddress().equals(caller.getEntryPoint())) return true;
        CodeBlockReferenceIterator si = b.getSources(TaskMonitor.DUMMY);
        while (si.hasNext()) {
          CodeBlockReference ref = si.next();
          if (!ref.getFlowType().isCall() && caller.getBody().contains(ref.getSourceAddress())) todo.add(ref.getSourceBlock());
        }
      }
    }
    catch (ghidra.util.exception.CancelledException e) { }
    return false;
  }

  /** abi's sites: what each call site (at most 20) does with the registers - the bytes its caller writes into each
   *  just before it (callerSets: 1, 2, 4; 0: no write on the straight path back, but one on every path from the
   *  caller's entry - set, how wide not seen), the ones it passes on from the caller's entry (passedFromEntry:
   *  transit), EAX after it (used, unused, unclear; passed: a tail call, the caller returns what the callee leaves).
   *  A JMP to the entry from another function (a jump reference, or Ghidra's call terminator) is a site with tail */
  JsonArray callSitesOf(Function f) {
    JsonArray out = new JsonArray();
    FunctionManager fm = currentProgram.getFunctionManager();
    for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
      RefType t = ref.getReferenceType();
      Address at = ref.getFromAddress();
      Function caller = fm.getFunctionContaining(at);
      Instruction ins = currentProgram.getListing().getInstructionAt(at);
      boolean tail = (t.isJump() || (ins != null && ins.getMnemonicString().equals("JMP")))
          && caller != null && !caller.equals(f);
      if (!t.isCall() && !tail) continue;
      if (out.size() >= 20) break;
      JsonObject site = new JsonObject();
      site.addProperty("at", h(at));
      if (caller != null) {
        site.addProperty("caller", h(caller.getEntryPoint()));
        site.addProperty("caller_name", caller.getName(true));
      }
      JsonObject sets = new JsonObject();
      JsonArray passes = new JsonArray();
      for (String r : ABI_REGS) {
        int w = callerSets(at, r);
        if (w > 0) sets.addProperty(r, w);
        else if (caller != null && passedFromEntry(caller, at, r)) passes.add(r);
        else if (caller != null) sets.addProperty(r, 0);
      }
      site.add("sets", sets);
      site.add("passes", passes);
      int e = tail ? 0 : readsEaxAfter(at);
      site.addProperty("eax", tail ? "passed" : e > 0 ? "used" : e == 0 ? "unused" : "unclear");
      site.addProperty("tail", tail);
      out.add(site);
    }
    return out;
  }

  /** the stack half: the stack slots the decompiler's data flow reads (offset -> size), or null with the reason in err */
  static TreeMap<Integer, Integer> stackInputs(DecompInterface di, Function f, int timeout, int ptr, StringBuilder err) {
    DecompileResults res = di.decompileFunction(f, timeout, TaskMonitor.DUMMY);
    HighFunction hf = res.decompileCompleted() ? res.getHighFunction() : null;
    if (hf == null) { err.append("decompiler: ").append(res.getErrorMessage()); return null; }
    TreeMap<Integer, Integer> stack = new TreeMap<>();
    Iterator<PcodeOpAST> ops = hf.getPcodeOps();
    while (ops.hasNext())
      for (Varnode v : ops.next().getInputs())
        if (v != null && v.isInput() && v.getAddress().isStackAddress() && v.getOffset() >= ptr)
          stack.merge((int) v.getOffset(), v.getSize(), Math::max);
    return stack;
  }

  JsonObject abiOf(Function f, int timeout) {
    StringBuilder err = new StringBuilder();
    TreeMap<Integer, Integer> stack = stackInputs(decompHigh(), f, timeout, currentProgram.getDefaultPointerSize(), err);
    return abiOf(f, stack, err.toString());
  }

  /** the whole answer for one function: its registers (regsOf), the stack slots given, RET N, EAX after the call */
  JsonObject abiOf(Function f, TreeMap<Integer, Integer> stack, String err) {
    JsonObject o = funcBrief(f);
    o.addProperty("signature", f.getSignature().getPrototypeString(true));
    o.addProperty("signature_source", f.getSignatureSource().toString());
    int purge = knownPurge(f);  // unknown to Ghidra: the RETs (else the convention would guess callee-cleans)
    o.addProperty("stack_purge", purge);
    if (stack == null) { o.addProperty("error", err); return o; }
    JsonObject rg = regsOf(f, 0);
    if (rg.has("error")) { o.addProperty("error", rg.get("error").getAsString()); return o; }
    for (String k : List.of("input_registers", "callers_set", "doubtful_registers", "narrowed_registers"))
      if (rg.has(k)) o.add(k, rg.get(k));
    int unbacked = rg.get("unbacked").getAsInt();
    Map<String, Integer> regs = new LinkedHashMap<>();
    for (JsonElement e : rg.getAsJsonArray("input_registers")) {
      String[] s = e.getAsString().split(":");
      regs.put(s[0], s.length > 1 ? Integer.parseInt(s[1]) : 4);
    }
    List<String> order = new ArrayList<>(regs.keySet());
    int yes = 0, no = 0, unknown = 0, sites = 0;
    for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
      if (!ref.getReferenceType().isCall() || sites >= 20) continue;
      sites++;
      int v = readsEaxAfter(ref.getFromAddress());
      if (v > 0) yes++; else if (v == 0) no++; else unknown++;
    }
    JsonArray st = new JsonArray();
    for (Map.Entry<Integer, Integer> e : stack.entrySet()) st.add(String.format("+0x%x:%d", e.getKey(), e.getValue()));
    o.add("stack_inputs", st);
    JsonObject ret = new JsonObject();
    ret.addProperty("used", yes);
    ret.addProperty("unused", no);
    ret.addProperty("unclear", unknown);
    o.add("eax_after_call", ret);
    // the stack arguments: the slots read, at least as many as RET N removes (purge 0: as far as they are read)
    int slot = currentProgram.getDefaultPointerSize();
    int stackEnd = stack.isEmpty() ? slot : stack.lastKey() + Math.max(slot, stack.lastEntry().getValue());
    if (purge > 0 && purge != Function.UNKNOWN_STACK_DEPTH_CHANGE) stackEnd = Math.max(stackEnd, slot + purge);
    List<String> args = new ArrayList<>();
    for (String r : order) {
      int size = regs.get(r);
      Register reg = currentProgram.getLanguage().getRegister(currentProgram.getRegister(r).getAddress(), size);
      if (reg == null) { reg = currentProgram.getRegister(r); size = 4; }  // no part that small (SI has no byte)
      String type = size == 1 ? "char" : size == 2 ? "short" : "int";
      args.add(type + " " + r.toLowerCase() + "@<" + reg.getName().toLowerCase() + ">");
    }
    for (int off = slot; off < stackEnd; off += slot) {
      int size = stack.getOrDefault(off, slot);
      args.add((size == 8 ? "longlong" : "int") + String.format(" s%02x", off));
      if (size == 8) off += slot;
    }
    boolean returns = yes > 0 || (no == 0 && unknown > 0) || sites == 0;
    String rt = !returns ? "void" : retByte(f) ? "char" : "int";  // AL only (a bool): the rest of EAX is junk
    boolean stackOnly = order.isEmpty();
    boolean unknownPurge = purge == Function.UNKNOWN_STACK_DEPTH_CHANGE;  // no RET N to go by: caller cleans assumed
    boolean callerCleans = purge == 0 || unknownPurge;
    String conv;
    if (stackOnly) conv = callerCleans ? "__cdecl" : "__stdcall";
    else if (order.equals(List.of("ECX")) && regs.get("ECX") == 4 && (!callerCleans || stackEnd == slot))
      conv = "__thiscall";
    else if (order.equals(List.of("ECX", "EDX")) && regs.get("ECX") == 4 && regs.get("EDX") == 4 && (!callerCleans || stackEnd == slot))
      conv = "__fastcall";
    else conv = callerCleans ? "__usercall" : "__userpurge";
    if (!conv.startsWith("__user")) {  // the standard conventions name no registers
      List<String> plain = new ArrayList<>();
      if (!conv.equals("__thiscall")) for (String r : order) plain.add("int " + r.toLowerCase());
      for (String s : args.subList(order.size(), args.size())) plain.add(s);
      args = plain;
    }
    o.addProperty("convention", conv);
    String pname = f.getName().replaceAll("[^A-Za-z0-9_]", "_");
    if (!pname.matches("[A-Za-z_].*")) pname = "_" + pname;
    o.addProperty("suggested", rt + " " + conv + " " + pname + "(" + String.join(", ", args) + ")");
    // high: callers agree on EAX (or there are none), RET N known and every stack slot up to it read, callers set
    // the registers
    boolean agree = sites == 0 || (yes > 0 && no == 0) || (no > 0 && yes == 0);
    boolean slotsRead = purge <= 0 || purge == Function.UNKNOWN_STACK_DEPTH_CHANGE || stack.size() * slot >= purge;
    // a register read that may be an argument after all; a register narrowed to the part its callers write
    boolean doubts = rg.has("doubtful_registers") || rg.has("narrowed_registers");
    int ok = (agree ? 1 : 0) + (slotsRead && !unknownPurge ? 1 : 0) + (unbacked == 0 && !doubts ? 1 : 0);
    o.addProperty("confidence", ok == 3 ? "high" : ok == 2 ? "medium" : "low");
    // a signature someone set, against the code; where they differ, the code's placement with the names and types
    // of the arguments the signature has in the same places
    if (f.getSignatureSource() != SourceType.DEFAULT && f.getSignatureSource() != SourceType.ANALYSIS) {
      Set<String> doubtful = new HashSet<>();
      if (rg.has("doubtful_registers")) for (JsonElement e : rg.getAsJsonArray("doubtful_registers")) doubtful.add(e.getAsString());
      JsonArray cf = signatureConflicts(f, regs, doubtful);
      if (cf.size() > 0) {
        o.add("conflicts", cf);
        // a signature with another amount of stack arguments has them in other places (names shifted by one):
        // only its register arguments are taken then
        int sigStack = 0;
        for (Parameter p : f.getParameters())
          if (p.getVariableStorage().isStackStorage()) sigStack += (p.getLength() + slot - 1) / slot * slot;
        o.addProperty("merged", merged(f, rt, conv, pname, order, regs, stack, stackEnd, sigStack == stackEnd - slot));
      }
    }
    return o;
  }

  /** where a function's signature and its code disagree: the stack its RETs remove, the registers read on entry */
  JsonArray signatureConflicts(Function f, Map<String, Integer> inRegs, Set<String> doubtful) {
    JsonArray cf = new JsonArray();
    int stackBytes = 0;
    Map<String, Integer> sigRegs = new LinkedHashMap<>();  // base register -> the size the signature gives it
    for (Parameter p : f.getParameters()) {
      VariableStorage vs = p.getVariableStorage();
      if (vs.isStackStorage()) stackBytes += (p.getLength() + 3) / 4 * 4;
      else if (vs.getRegisters() != null)
        for (Register r : vs.getRegisters()) sigRegs.merge(r.getBaseRegister().getName(), r.getMinimumByteSize(), Math::max);
    }
    String cc = baseConv(f.getCallingConventionName());
    int sigPurge = f.hasCustomVariableStorage() ? f.getStackPurgeSize()
        : List.of("__stdcall", "__thiscall", "__fastcall").contains(cc) ? stackBytes : 0;
    int rp = retPurge(f);
    if (rp != Function.UNKNOWN_STACK_DEPTH_CHANGE && sigPurge != Function.UNKNOWN_STACK_DEPTH_CHANGE && rp != sigPurge)
      cf.add("the signature has it remove " + sigPurge + " bytes of stack, its RETs remove " + rp);
    for (Map.Entry<String, Integer> e : inRegs.entrySet()) {
      String r = e.getKey();
      if (!sigRegs.containsKey(r)) cf.add("reads " + r + " on entry, not in the signature");
      else if (e.getValue() < sigRegs.get(r))  // callers give a byte, the signature takes the whole register
        cf.add(r + ": " + e.getValue() + " bytes given by the callers, the signature takes " + sigRegs.get(r));
    }
    for (String r : sigRegs.keySet())
      if (!inRegs.containsKey(r) && !doubtful.contains(r)) cf.add(r + " in the signature, not read on entry");
    return cf;
  }

  /** the code's prototype (abiOf's placement) with the name and type of the signature's argument in each place (on
   *  the stack only if the signature has as many bytes of stack arguments as the code); the signature's return type
   *  unless it has none */
  String merged(Function f, String rt, String conv, String pname, List<String> order, Map<String, Integer> regs,
                TreeMap<Integer, Integer> stack, int stackEnd, boolean stackAgrees) {
    Map<String, Parameter> byReg = new HashMap<>();
    Map<Integer, Parameter> byOff = new HashMap<>();
    for (Parameter p : f.getParameters()) {
      VariableStorage vs = p.getVariableStorage();
      if (vs.isStackStorage()) { if (stackAgrees) byOff.put(vs.getStackOffset(), p); }
      else if (vs.isRegisterStorage()) byReg.put(vs.getRegister().getBaseRegister().getName(), p);
    }
    boolean user = conv.startsWith("__user");
    List<String> args = new ArrayList<>();
    if (!conv.equals("__thiscall"))  // its this is Ghidra's own
      for (String r : order) {
        Parameter p = byReg.get(r);
        int size = regs.get(r);
        Register reg = currentProgram.getLanguage().getRegister(currentProgram.getRegister(r).getAddress(), size);
        boolean fits = p != null && p.getLength() <= size;  // the signature's type, unless wider than the callers give
        if (fits) reg = p.getRegister();
        if (reg == null) { reg = currentProgram.getRegister(r); size = 4; }
        String type = fits ? p.getDataType().getDisplayName() : size == 1 ? "char" : size == 2 ? "short" : "int";
        String name = p != null ? p.getName() : r.toLowerCase();
        args.add(type + " " + name + (user ? "@<" + reg.getName().toLowerCase() + ">" : ""));
      }
    int slot = currentProgram.getDefaultPointerSize();
    for (int off = slot; off < stackEnd; off += slot) {
      Parameter p = byOff.get(off);
      if (p != null) {
        args.add(p.getDataType().getDisplayName() + " " + p.getName());
        off += Math.max(0, (p.getLength() + slot - 1) / slot - 1) * slot;
      }
      else {
        int size = stack.getOrDefault(off, slot);
        args.add((size == 8 ? "longlong" : "int") + String.format(" s%02x", off));
        if (size == 8) off += slot;
      }
    }
    DataType ort = f.getReturnType();
    String ret = ort instanceof Undefined || ort instanceof DefaultDataType ? rt : ort.getDisplayName();
    return ret + " " + conv + " " + pname + "(" + String.join(", ", args) + ")";
  }

  /** does every RET hand back AL alone? The last write to EAX on each path to it (backwards through the jumps that
   *  reach it): AL (MOV AL / SETcc AL / XOR AL,AL) - yes; a small constant in EAX (XOR EAX,EAX) - either; anything
   *  else (EAX computed, a call's result, EAX from the caller) - no */
  boolean retByte(Function f) {
    Listing l = currentProgram.getListing();
    ReferenceManager rm = currentProgram.getReferenceManager();
    boolean al = false;
    for (Instruction r : l.getInstructions(f.getBody(), true)) {
      if (!r.getMnemonicString().equals("RET")) continue;
      Deque<Instruction> todo = new ArrayDeque<>();
      Set<Address> seen = new HashSet<>();
      todo.add(r);
      while (!todo.isEmpty()) {
        Instruction at = todo.pop();
        if (seen.size() > 400) return false;
        List<Address> from = new ArrayList<>();
        if (at.getFallFrom() != null) from.add(at.getFallFrom());
        for (Reference ref : rm.getReferencesTo(at.getAddress()))
          if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isCall()) from.add(ref.getFromAddress());
        if (from.isEmpty() || at.getAddress().equals(f.getEntryPoint())) return false;  // EAX as it came in
        for (Address a : from) {
          if (!seen.add(a) || !f.getBody().contains(a)) continue;
          Instruction i = l.getInstructionAt(a);
          if (i == null) return false;
          int w = eaxWrite(i);
          if (w == 1) al = true;
          else if (w == 4) return false;
          else if (w < 0) todo.add(i);
        }
      }
    }
    return al;
  }

  /** what one instruction leaves in EAX: 1 AL alone, 0 a constant that fits a byte, 4 anything else, -1 untouched */
  static int eaxWrite(Instruction i) {
    if (i.getFlowType().isCall()) return 4;
    String t = i.toString();
    for (Object o : i.getResultObjects()) {
      if (!(o instanceof Register) || !((Register) o).getBaseRegister().getName().equals("EAX")) continue;
      if (((Register) o).getName().equals("AL")) return 1;
      if (t.equals("XOR EAX,EAX") || t.equals("SUB EAX,EAX") || t.matches("MOV EAX,0x[0-9a-f]{1,2}")) return 0;
      return 4;
    }
    return -1;
  }

  // decompilers for the pages of abi, one per worker thread (each is its own native process)
  final List<DecompInterface> abiPool = Collections.synchronizedList(new ArrayList<>());
  final ThreadLocal<DecompInterface> abiDecomp = ThreadLocal.withInitial(() -> {
    DecompInterface di = new DecompInterface();
    DecompileOptions opts = new DecompileOptions();
    opts.grabFromProgram(currentProgram);
    di.setOptions(opts);
    di.toggleCCode(false);
    di.toggleSyntaxTree(true);
    di.setSimplificationStyle("decompile");
    di.openProgram(currentProgram);
    abiPool.add(di);
    return di;
  });
  // the same with the C text, for quality
  final ThreadLocal<DecompInterface> cDecomp = ThreadLocal.withInitial(() -> {
    DecompInterface di = new DecompInterface();
    DecompileOptions opts = new DecompileOptions();
    opts.grabFromProgram(currentProgram);
    di.setOptions(opts);
    di.toggleCCode(true);
    di.toggleSyntaxTree(true);
    di.setSimplificationStyle("decompile");
    di.openProgram(currentProgram);
    abiPool.add(di);
    return di;
  });
  java.util.concurrent.ExecutorService abiWorkers;

  /** {at} one function, or {regex?, start?, limit?, unsigned?, threads?} a page in address order from start (next:
   *  where the next page starts); unsigned: only functions whose signature nobody set. A page's registers come first
   *  (fast, shared cache), then its decompilations run on threads (default: the cores less one, at most 8) */
  JsonElement abi(JsonObject a) throws Exception {
    int timeout = limit(a, "timeout", 30);
    if (a.has("at") && !a.get("at").isJsonNull()) {
      Function f = func(a);
      JsonObject o = abiOf(f, timeout);
      if (a.has("sites") && a.get("sites").getAsBoolean()) o.add("call_sites", callSitesOf(f));
      return o;
    }
    Pattern re = Pattern.compile(str(a, "regex", ".*"), Pattern.CASE_INSENSITIVE);
    int limit = limit(a, "limit", 50);
    boolean unsigned = a.has("unsigned") && a.get("unsigned").getAsBoolean();
    boolean signed = a.has("signed") && a.get("signed").getAsBoolean();  // only those whose signature someone set
    Address from = a.has("start") && !a.get("start").isJsonNull() ? addr(a, "start") : currentProgram.getMinAddress();
    List<Function> fs = new ArrayList<>();
    String next = null;
    for (Function f : currentProgram.getFunctionManager().getFunctions(from, true)) {
      if (f.isThunk() || f.isExternal()) continue;
      if (!re.matcher(f.getName(true)).find()) continue;
      boolean set = f.getSignatureSource() != SourceType.DEFAULT && f.getSignatureSource() != SourceType.ANALYSIS;
      if ((unsigned && set) || (signed && !set)) continue;
      if (fs.size() >= limit) { next = h(f.getEntryPoint()); break; }
      fs.add(f);
    }
    for (Function f : fs) regsOf(f, 0);
    int threads = Math.max(1, Math.min(num(a, "threads", Math.min(8, Runtime.getRuntime().availableProcessors() - 1)), 16));
    if (abiWorkers == null || ((java.util.concurrent.ThreadPoolExecutor) abiWorkers).getCorePoolSize() != threads) {
      if (abiWorkers != null) abiWorkers.shutdown();
      abiWorkers = java.util.concurrent.Executors.newFixedThreadPool(threads, rr -> { Thread t = new Thread(rr, "rt-abi"); t.setDaemon(true); return t; });
    }
    int ptr = currentProgram.getDefaultPointerSize();
    List<java.util.concurrent.Future<Object[]>> futs = new ArrayList<>();
    for (Function f : fs)
      futs.add(abiWorkers.submit(() -> {
        StringBuilder err = new StringBuilder();
        TreeMap<Integer, Integer> st = stackInputs(abiDecomp.get(), f, timeout, ptr, err);
        return new Object[] { st, err.toString() };
      }));
    JsonArray r = new JsonArray();
    for (int i = 0; i < fs.size(); i++) {
      Object[] res = futs.get(i).get();
      @SuppressWarnings("unchecked") TreeMap<Integer, Integer> st = (TreeMap<Integer, Integer>) res[0];
      r.add(abiOf(fs.get(i), st, (String) res[1]));
    }
    JsonObject o = page(r, next != null);
    if (next != null) o.addProperty("next", next);
    o.addProperty("threads", threads);
    return o;
  }

  /** {regex?, threads?, timeout?} - the decompiler's own signs of a prototype it had to guess around, for every
   *  function (or those whose name matches): unaff_ (a register no signature explains), in_ (an input the prototype
   *  lacks), extraout_ (a result the callee's prototype does not return), warnings. Totals and {entry: [unaff, in,
   *  extraout, warnings, decompiled 0/1]} to compare two runs function by function */
  JsonElement quality(JsonObject a) throws Exception {
    int timeout = limit(a, "timeout", 30);
    Pattern re = Pattern.compile(str(a, "regex", ".*"), Pattern.CASE_INSENSITIVE);
    List<Function> fs = new ArrayList<>();
    for (Function f : currentProgram.getFunctionManager().getFunctions(true))
      if (!f.isThunk() && !f.isExternal() && re.matcher(f.getName(true)).find()) fs.add(f);
    int threads = Math.max(1, Math.min(num(a, "threads", Math.min(8, Runtime.getRuntime().availableProcessors() - 1)), 16));
    if (abiWorkers == null || ((java.util.concurrent.ThreadPoolExecutor) abiWorkers).getCorePoolSize() != threads) {
      if (abiWorkers != null) abiWorkers.shutdown();
      abiWorkers = java.util.concurrent.Executors.newFixedThreadPool(threads, rr -> { Thread t = new Thread(rr, "rt-abi"); t.setDaemon(true); return t; });
    }
    List<java.util.concurrent.Future<int[]>> futs = new ArrayList<>();
    for (Function f : fs)
      futs.add(abiWorkers.submit(() -> {
        DecompileResults res = cDecomp.get().decompileFunction(f, timeout, TaskMonitor.DUMMY);
        boolean ok = res.decompileCompleted() && res.getDecompiledFunction() != null;
        String c = ok ? res.getDecompiledFunction().getC() : "";
        int w = 0;
        for (String line : c.split("\n")) {
          String low = line.toLowerCase(Locale.ROOT);
          // a register prototype always gets the first one, a call fixup the second
          if ((low.contains("warning") || low.contains("error")) && !low.contains("unknown calling convention")
              && !low.contains("replaced with injection")) w++;
        }
        return new int[] { occurrences(c, "\\bunaff_[A-Za-z0-9_]+\\b"), occurrences(c, "\\bin_[A-Za-z0-9_]+\\b"),
            occurrences(c, "\\bextraout_[A-Za-z0-9_]+\\b"), w, ok ? 1 : 0 };
      }));
    JsonObject per = new JsonObject();
    int[] tot = new int[5];
    for (int i = 0; i < fs.size(); i++) {
      int[] m = futs.get(i).get();
      JsonArray row = new JsonArray();
      for (int k = 0; k < m.length; k++) { row.add(m[k]); tot[k] += m[k]; }
      per.add(h(fs.get(i).getEntryPoint()), row);
    }
    JsonObject o = new JsonObject();
    o.addProperty("functions", fs.size());
    o.addProperty("unaff", tot[0]); o.addProperty("in", tot[1]); o.addProperty("extraout", tot[2]);
    o.addProperty("warnings", tot[3]); o.addProperty("decompiled", tot[4]);
    o.add("per_function", per);
    return o;
  }

  // ---------- switches (cases) ----------
  static final Pattern JMP_TABLE = Pattern.compile("^JMP dword ptr \\[(?:(\\w+)\\*0x4 \\+ )?0x([0-9a-fA-F]+)(?: \\+ (\\w+)\\*0x4)?\\]$");
  static final Pattern MOVZX_INDEX = Pattern.compile("^MOVZX (\\w+),byte ptr \\[(\\w+) \\+ 0x([0-9a-fA-F]+)\\]$");

  /** the C string a table entry points to, or null */
  String stringAt(Address p) {
    try {
      Data d = currentProgram.getListing().getDataAt(p);
      if (d != null && d.hasStringValue()) return String.valueOf(d.getValue());
      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < 80; i++) {
        byte c = currentProgram.getMemory().getByte(p.add(i));
        if (c == 0) return sb.length() > 0 ? sb.toString() : null;
        if (c < 0x20 || c > 0x7e) return null;
        sb.append((char) c);
      }
    }
    catch (Exception e) { }
    return null;
  }

  Address ptrAt(Address x) throws Exception {
    return toAddr(currentProgram.getMemory().getInt(x) & 0xffffffffL);
  }

  /** a table switch read from the code itself: JMP [reg*4 + table], the bound from CMP reg,N + JA just before it, an
   *  optional byte index table (MOVZX reg,byte [reg + index]) - for switches the decompiler could not recover */
  final Set<Address> guessed = new HashSet<>();  // switches whose case count tableCases guessed

  List<long[]> tableCases(Instruction jmp, JsonObject a) throws Exception {
    java.util.regex.Matcher m = JMP_TABLE.matcher(jmp.toString());
    Address table = a.has("table") ? addr(a, "table") : m.matches() ? toAddr(Long.parseLong(m.group(2), 16)) : null;
    if (table == null) throw new IllegalArgumentException("cases: " + h(jmp.getAddress()) + " is no JMP [reg*4 + table]; give table and count");
    int count = num(a, "count", 0);
    Address index = a.has("index") ? addr(a, "index") : null;
    Instruction i = jmp;
    for (int k = 0; k < 8 && (count == 0 || index == null) && (i = i.getPrevious()) != null; k++) {
      java.util.regex.Matcher mz = MOVZX_INDEX.matcher(i.toString());
      if (index == null && mz.matches() && !a.has("table")) index = toAddr(Long.parseLong(mz.group(3), 16));
      if (count == 0 && i.getMnemonicString().equals("CMP") && i.getScalar(1) != null) {
        Instruction j = i.getNext();
        if (j != null && j.getMnemonicString().equals("JA"))
          count = (int) i.getScalar(1).getUnsignedValue() + 1;
      }
    }
    if (count == 0 && index == null) {  // no bound check (the callers keep the value in range): entries while they
      // point at code near the jump - a guess, said so in the answer
      MemoryBlock blk = currentProgram.getMemory().getBlock(jmp.getAddress());
      for (int v = 0; v < 1024; v++) {
        Address t = ptrAt(table.add(4L * v));
        if (!blk.contains(t) || Math.abs(t.subtract(jmp.getAddress())) > 0x10000) break;
        count++;
      }
      guessed.add(jmp.getAddress());
    }
    if (count <= 0 || count > 4096) throw new IllegalArgumentException("cases: no bound found before " + h(jmp.getAddress()) + "; give count");
    List<long[]> r = new ArrayList<>();  // {value, target}
    for (int v = 0; v < count; v++) {
      int slot = v;
      if (index != null) slot = currentProgram.getMemory().getByte(index.add(v)) & 0xff;
      r.add(new long[] { v, ptrAt(table.add(4L * slot)).getOffset() });
    }
    return r;
  }

  /** {at (the function or its JMP), names?, base?, table?, count?, index?, apply?, prefix?} - the cases of the
   *  function's table switches: value, target, the name from a table of string pointers (names + 4*(value+base)),
   *  whether the target is inside the function, the functions the case calls first. The decompiler's switches are
   *  used where it recovered them, else the JMP's own table (table/count/index override). apply: a label on every
   *  target (prefix::case_<name>) and, for targets outside the function, a jump reference so the body takes them in
   *  (journaled as "address,flow,<target>,") */
  JsonElement cases(JsonObject a) throws Exception {
    Address at = addr(a, "at");
    Function f = currentProgram.getFunctionManager().getFunctionContaining(at);
    if (f == null) throw new IllegalArgumentException("no function at " + h(at));
    boolean apply = a.has("apply") && a.get("apply").getAsBoolean();
    Address names = a.has("names") ? addr(a, "names") : null;
    int base = num(a, "base", 0);
    String prefix = str(a, "prefix", f.getParentNamespace().isGlobal() ? f.getName() : f.getParentNamespace().getName(true));
    Listing l = currentProgram.getListing();
    // the switches: {jmp address -> cases}
    Map<Address, List<long[]>> sw = new LinkedHashMap<>();
    guessed.clear();
    Instruction atIns = l.getInstructionAt(at);
    boolean onJmp = atIns != null && atIns.getFlowType().isJump() && atIns.getFlowType().isComputed();
    if (!onJmp && !a.has("table")) {
      DecompileResults res = decompHigh().decompileFunction(f, limit(a, "timeout", 60), TaskMonitor.DUMMY);
      HighFunction hf = res.decompileCompleted() ? res.getHighFunction() : null;
      if (hf != null)
        for (ghidra.program.model.pcode.JumpTable jt : hf.getJumpTables()) {
          Address[] t = jt.getCases();
          Integer[] v = jt.getLabelValues();
          List<long[]> cs = new ArrayList<>();
          for (int k = 0; k < t.length; k++) cs.add(new long[] { v != null && k < v.length ? v[k] : k, t[k].getOffset() });
          sw.put(jt.getSwitchAddress(), cs);
        }
    }
    // computed jumps the decompiler gave up on (or the one asked for): their own table
    for (Instruction i : l.getInstructions(f.getBody(), true)) {
      if (!(i.getFlowType().isJump() && i.getFlowType().isComputed()) || sw.containsKey(i.getAddress())) continue;
      if (onJmp && !i.getAddress().equals(at)) continue;
      try { sw.put(i.getAddress(), tableCases(i, a)); }
      catch (IllegalArgumentException e) { if (onJmp) throw e; }
    }
    if (onJmp && !sw.containsKey(at)) sw.put(at, tableCases(atIns, a));
    JsonArray out = new JsonArray();
    int labelled = 0, joined = 0;
    for (Map.Entry<Address, List<long[]>> e : sw.entrySet()) {
      Set<Long> starts = new HashSet<>();
      for (long[] c : e.getValue()) starts.add(c[1]);
      JsonObject so = new JsonObject();
      so.addProperty("switch", h(e.getKey()));
      if (guessed.contains(e.getKey())) so.addProperty("count_guessed", true);
      JsonArray cs = new JsonArray();
      Map<Long, String> labelOf = new HashMap<>();
      for (long[] c : e.getValue()) {
        Address t = toAddr(c[1]);
        JsonObject co = new JsonObject();
        co.addProperty("value", c[0]);
        co.addProperty("target", h(t));
        String name = null;
        if (names != null) {
          try { name = stringAt(ptrAt(names.add(4L * (c[0] + base)))); } catch (Exception ex) { }
          if (name != null) co.addProperty("name", name);
        }
        co.addProperty("in_function", f.getBody().contains(t));
        // what the case calls before it leaves: straight-line from the target to the next case or an unconditional jump
        JsonArray calls = new JsonArray();
        Instruction i = l.getInstructionAt(t);
        for (int k = 0; i != null && k < 60 && calls.size() < 6; k++, i = i.getNext()) {
          if (k > 0 && starts.contains(i.getAddress().getOffset())) break;
          if (i.getFlowType().isCall())
            for (Address to : i.getFlows()) {
              Function g = currentProgram.getFunctionManager().getFunctionAt(to);
              calls.add(g != null ? g.getName(true) : h(to));
            }
          if (i.getFlowType().isTerminal() || i.getFlowType().isJump() && !i.getFlowType().isConditional()) break;
        }
        co.add("calls", calls);
        cs.add(co);
        if (!labelOf.containsKey(c[1])) labelOf.put(c[1], name != null ? name : "case_" + c[0]);
      }
      so.add("cases", cs);
      out.add(so);
      if (!apply) continue;
      for (Map.Entry<Long, String> le : labelOf.entrySet()) {
        Address t = toAddr(le.getKey());
        if (!f.getBody().contains(t)) { flowRef(e.getKey(), t, f); joined++; }
        String lab = le.getValue().replaceAll("[^A-Za-z0-9_]", "_");
        if (!lab.startsWith("case_")) lab = "case_" + lab;
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(t);
        if (s != null && s.getSource() == SourceType.USER_DEFINED) continue;  // a name someone gave stays
        JsonObject ra = new JsonObject();
        ra.addProperty("at", h(t));
        ra.addProperty("name", prefix + "::" + lab);
        ra.addProperty("kind", "label");
        rename(ra);
        labelled++;
      }
    }
    JsonObject o = funcBrief(f);
    o.add("switches", out);
    if (apply) { o.addProperty("labelled", labelled); o.addProperty("joined", joined); }
    return o;
  }

  /** a computed-jump reference from a switch's JMP to a case target, the target disassembled, the function's body
   *  recomputed so it takes the case in; journaled as "address,flow,<target>," */
  void flowRef(Address from, Address to, Function f) throws Exception {
    ReferenceManager rm = currentProgram.getReferenceManager();
    boolean has = false;
    for (Reference r : rm.getReferencesFrom(from)) if (r.getToAddress().equals(to)) has = true;
    if (!has) rm.addMemoryReference(from, to, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED, 0);
    if (currentProgram.getListing().getInstructionAt(to) == null) new DisassembleCommand(to, null, true).applyTo(currentProgram);
    Function other = currentProgram.getFunctionManager().getFunctionAt(to);
    if (other != null && other != f) throw new IllegalArgumentException("case " + h(to) + " is the entry of " + other.getName(true) + " (merge it first)");
    CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor);
    log(from, "flow", h(to), "");
  }

  /** {at, to, operand?} - a data reference from an instruction's operand to an address (an immediate or displacement
   *  that is really an address: a vtable stored, a table base): the operand whose 32-bit value is "to" unless the
   *  operand's index is given. Journaled as "address,ref,<to>,<op>"; rt asm then writes that field through a label */
  JsonElement dataRef(JsonObject a) throws Exception {
    Address from = addr(a, "at"), to = addr(a, "to");
    Instruction ins = currentProgram.getListing().getInstructionAt(from);
    if (ins == null) throw new IllegalArgumentException("dataref: no instruction at " + h(from));
    int op = num(a, "operand", -1);
    if (op < 0)
      for (int k = 0; k < ins.getNumOperands() && op < 0; k++)
        for (Object obj : ins.getOpObjects(k))
          if (obj instanceof Scalar sc && sc.bitLength() == 32 && sc.getUnsignedValue() == to.getOffset()) { op = k; break; }
    boolean clear = a.has("clear") && a.get("clear").getAsBoolean();
    // clear: a reference the analysis inferred from a register's value ([EAX + 0x10] -> one element of a list) is held
    // by no operand's bytes - with no operand given it goes whichever operand carries it
    if (op < 0 && !clear) throw new IllegalArgumentException("dataref: no operand of " + ins + " holds " + h(to));
    ReferenceManager rm = currentProgram.getReferenceManager();
    boolean has = false;
    // per operand: MOV [0x180],0x180 has two address fields, the destination's reference does not cover the immediate
    for (Reference r : rm.getReferencesFrom(from))
      if (r.getToAddress().equals(to) && (r.getOperandIndex() == op || op < 0)) {
        has = true;
        // clear: the value only looks like an address (a colour 0x55ff55, a mask): no reference, the bytes stay
        if (clear) rm.delete(r);
      }
    if (!has && !clear) rm.addMemoryReference(from, to, RefType.DATA, SourceType.USER_DEFINED, op);
    log(from, clear ? "noref" : "ref", h(to), String.valueOf(op));
    JsonObject o = new JsonObject();
    o.addProperty("at", h(from)); o.addProperty("to", h(to)); o.addProperty("op", op); o.addProperty("changed", clear == has);
    o.addProperty("instruction", ins.toString());
    return o;
  }

  /** {at (the jump), to} - the journal's replay of flowRef */
  JsonElement flow(JsonObject a) throws Exception {
    Address from = addr(a, "at"), to = addr(a, "to");
    Function f = currentProgram.getFunctionManager().getFunctionContaining(from);
    if (f == null) throw new IllegalArgumentException("no function at " + h(from));
    flowRef(from, to, f);
    JsonObject o = funcBrief(f);
    o.addProperty("contains", f.getBody().contains(to));
    return o;
  }

  // ---------- subsystems (deps) ----------
  /** a function's group: the first depth parts of its namespace ("Render", "Ui"); none - "(global)" */
  static String groupOf(Function f, int depth) {
    Namespace ns = f.getParentNamespace();
    if (ns == null || ns.isGlobal()) return "(global)";
    String[] parts = ns.getName(true).split("::");
    return String.join("::", Arrays.copyOf(parts, Math.min(depth, parts.length)));
  }

  /** the start of the global a data reference lands in (the defined data containing it), or the address itself */
  Address globalOf(Address x) {
    Data d = currentProgram.getListing().getDataContaining(x);
    return d != null ? d.getAddress() : x;
  }

  static JsonArray top(Map<String, Integer> m, int n) {
    List<Map.Entry<String, Integer>> l = new ArrayList<>(m.entrySet());
    l.sort((a, b) -> b.getValue() - a.getValue());
    JsonArray r = new JsonArray();
    for (Map.Entry<String, Integer> e : l.subList(0, Math.min(n, l.size()))) r.add(e.getKey() + " " + e.getValue());
    return r;
  }

  /** {depth?, ns?, limit?} - how the subsystems (namespaces, the first depth parts) depend on each other: calls
   *  between them and the globals they share. Without ns: every group with its size, calls in and out (to and from
   *  other groups), its main partners, the globals it uses and how many of those other groups use too. With ns: that
   *  group in detail - its entries (functions other groups call, by how many calls), the outside functions it calls,
   *  the globals it shares and with whom - the boundary a rewrite of the group would have */
  JsonElement deps(JsonObject a) throws Exception {
    int depth = num(a, "depth", 1), limit = limit(a, "limit", 30);
    String focus = str(a, "ns", null);
    FunctionManager fm = currentProgram.getFunctionManager();
    Memory mem = currentProgram.getMemory();
    Map<Function, String> grp = new HashMap<>();
    for (Function f : fm.getFunctions(true)) if (!f.isExternal()) grp.put(f, groupOf(f, depth));
    Map<String, int[]> size = new TreeMap<>();                  // group -> {functions, bytes}
    Map<String, Map<String, Integer>> out = new HashMap<>(), in = new HashMap<>();
    Map<Address, Set<String>> globalUsers = new HashMap<>();
    Map<String, Set<Address>> globalsOf = new HashMap<>();
    // with ns: entries (callee in ns <- callers outside), externals (callee outside <- callers in ns)
    Map<Function, Map<String, Integer>> entries = new HashMap<>();
    Map<Function, Integer> externals = new HashMap<>();
    for (Map.Entry<Function, String> e : grp.entrySet()) {
      Function f = e.getKey();
      String g = e.getValue();
      int[] s = size.computeIfAbsent(g, k -> new int[2]);
      s[0]++;
      s[1] += f.getBody().getNumAddresses();
      for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
        for (Reference r : i.getReferencesFrom()) {
          Address to = r.getToAddress();
          if (r.getReferenceType().isCall()) {
            Function c = fm.getFunctionAt(to);
            if (c == null) continue;
            if (c.isThunk() && c.getThunkedFunction(true) != null) c = c.getThunkedFunction(true);
            String cg = grp.get(c);
            if (cg == null || cg.equals(g)) continue;
            out.computeIfAbsent(g, k -> new HashMap<>()).merge(cg, 1, Integer::sum);
            in.computeIfAbsent(cg, k -> new HashMap<>()).merge(g, 1, Integer::sum);
            if (focus != null && cg.equals(focus)) entries.computeIfAbsent(c, k -> new HashMap<>()).merge(g, 1, Integer::sum);
            if (focus != null && g.equals(focus)) externals.merge(c, 1, Integer::sum);
          }
          else if (r.getReferenceType().isData()) {
            MemoryBlock b = mem.getBlock(to);
            if (b == null || b.isExecute() || !b.isLoaded() || b.getName().equals("tdb")) continue;  // not the TEB
            Address gl = globalOf(to);
            globalUsers.computeIfAbsent(gl, k -> new TreeSet<>()).add(g);
            globalsOf.computeIfAbsent(g, k -> new HashSet<>()).add(gl);
          }
        }
      }
    }
    JsonObject o = new JsonObject();
    o.addProperty("depth", depth);
    if (focus == null) {
      JsonArray groups = new JsonArray();
      List<String> names = new ArrayList<>(size.keySet());
      names.sort((x, y) -> size.get(y)[1] - size.get(x)[1]);
      for (String g : names) {
        if (groups.size() >= limit) break;
        JsonObject go = new JsonObject();
        go.addProperty("group", g);
        go.addProperty("functions", size.get(g)[0]);
        go.addProperty("bytes", size.get(g)[1]);
        Map<String, Integer> gi = in.getOrDefault(g, Map.of()), gout = out.getOrDefault(g, Map.of());
        go.addProperty("calls_in", gi.values().stream().mapToInt(Integer::intValue).sum());
        go.addProperty("calls_out", gout.values().stream().mapToInt(Integer::intValue).sum());
        go.add("from", top(gi, 5));
        go.add("to", top(gout, 5));
        Set<Address> gl = globalsOf.getOrDefault(g, Set.of());
        int shared = 0;
        for (Address x : gl) if (globalUsers.get(x).size() > 1) shared++;
        go.addProperty("globals", gl.size());
        go.addProperty("globals_shared", shared);
        groups.add(go);
      }
      o.add("groups", groups);
      o.addProperty("truncated", size.size() > limit);
      return o;
    }
    if (!size.containsKey(focus)) throw new IllegalArgumentException("no group " + focus + " at depth " + depth);
    o.addProperty("group", focus);
    o.addProperty("functions", size.get(focus)[0]);
    o.addProperty("bytes", size.get(focus)[1]);
    List<Function> ent = new ArrayList<>(entries.keySet());
    ent.sort((x, y) -> entries.get(y).values().stream().mapToInt(Integer::intValue).sum()
                      - entries.get(x).values().stream().mapToInt(Integer::intValue).sum());
    JsonArray ea = new JsonArray();
    for (Function f : ent.subList(0, Math.min(limit, ent.size()))) {
      JsonObject eo = new JsonObject();
      eo.addProperty("entry", h(f.getEntryPoint()));
      eo.addProperty("name", f.getName(true));
      eo.addProperty("calls", entries.get(f).values().stream().mapToInt(Integer::intValue).sum());
      eo.add("from", top(entries.get(f), 5));
      ea.add(eo);
    }
    o.addProperty("entries_total", ent.size());
    o.add("entries", ea);
    List<Function> ext = new ArrayList<>(externals.keySet());
    ext.sort((x, y) -> externals.get(y) - externals.get(x));
    JsonArray xa = new JsonArray();
    for (Function f : ext.subList(0, Math.min(limit, ext.size())))
      xa.add(h(f.getEntryPoint()) + " " + f.getName(true) + " " + externals.get(f));
    o.addProperty("calls_out_to_total", ext.size());
    o.add("calls_out_to", xa);
    List<Address> sh = new ArrayList<>();
    for (Address x : globalsOf.getOrDefault(focus, Set.of())) if (globalUsers.get(x).size() > 1) sh.add(x);
    sh.sort((x, y) -> globalUsers.get(y).size() - globalUsers.get(x).size());
    JsonArray ga = new JsonArray();
    for (Address x : sh.subList(0, Math.min(limit, sh.size()))) {
      Set<String> users = new TreeSet<>(globalUsers.get(x));
      users.remove(focus);
      ga.add(h(x) + (nameAt(x) != null ? " " + nameAt(x) : "") + " <- " + String.join(", ", users));
    }
    o.addProperty("globals", globalsOf.getOrDefault(focus, Set.of()).size());
    o.addProperty("globals_shared_total", sh.size());
    o.add("globals_shared", ga);
    return o;
  }

  // ---------- header for a hybrid: globals as references, adapters for register conventions ----------
  /** the user-named globals (labels in loaded, non-executable blocks) whose name matches gre */
  List<Symbol> headerGlobals(Pattern gre) {
    List<Symbol> r = new ArrayList<>();
    Memory mem = currentProgram.getMemory();
    for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
      if (s.getSymbolType() != SymbolType.LABEL || s.getSource() != SourceType.USER_DEFINED || s.isExternal()) continue;
      MemoryBlock b = mem.getBlock(s.getAddress());
      if (b == null || b.isExecute() || !b.isLoaded() || b.getName().equals("tdb")) continue;
      if (!gre.matcher(s.getName(true)).find()) continue;
      r.add(s);
    }
    r.sort(Comparator.comparing(Symbol::getAddress));
    return r;
  }

  /** the type a global's data has, if the header can name it (defined, exportable or built in) */
  DataType globalType(Symbol s) {
    Data d = currentProgram.getListing().getDataAt(s.getAddress());
    if (d == null || !d.isDefined()) return null;
    DataType t = d.getDataType();
    return t instanceof Undefined || t instanceof DefaultDataType ? null : t;
  }

  /** "inline auto& Name = *reinterpret_cast<T *>(0x...);" (arrays: a pointer to the first element), else the address */
  String globalLine(Symbol s, String id, DataType t) {
    String a = h(s.getAddress());
    if (t == null) return "constexpr uintptr_t " + id + "_addr = " + a + ";  // untyped\n";
    if (t instanceof Array arr) {
      // an array of arrays: the row as its own type (int[2][3] -> using id_row = int[3]; id_row *const id)
      DataType e = arr.getDataType();
      StringBuilder dims = new StringBuilder();
      for (; e instanceof Array ea; e = ea.getDataType()) dims.append('[').append(ea.getNumElements()).append(']');
      if (e.getDisplayName().contains("["))  // a pointer to an array: Ghidra's "int[3] *" is no C++ declarator
        return "constexpr uintptr_t " + id + "_addr = " + a + ";  // " + t.getDisplayName() + ": no C++ declarator made\n";
      String elem = e.getDisplayName() + dims, use = "";
      if (dims.length() > 0) { use = "using " + id + "_row = " + elem + ";\n"; elem = id + "_row"; }
      return use + "inline " + elem + " *const " + id + " = reinterpret_cast<" + elem + " *>(" + a + ");  // ["
          + arr.getNumElements() + "]\n";
    }
    if (t.getDisplayName().contains("["))
      return "constexpr uintptr_t " + id + "_addr = " + a + ";  // " + t.getDisplayName() + ": no C++ declarator made\n";
    return "inline auto &" + id + " = *reinterpret_cast<" + t.getDisplayName() + " *>(" + a + ");\n";
  }

  static String reg32(String r) {  // AL -> EAX, CX -> ECX ...
    switch (r.toUpperCase()) {
      case "AL": case "AH": case "AX": return "eax";
      case "CL": case "CH": case "CX": return "ecx";
      case "DL": case "DH": case "DX": return "edx";
      case "BL": case "BH": case "BX": return "ebx";
      case "SI": return "esi";
      case "DI": return "edi";
      case "BP": return "ebp";
      default: return r.toLowerCase();
    }
  }

  static final Set<String> GPR32 = Set.of("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp");
  static final Set<String> HIGH_BYTE = Set.of("AH", "BH", "CH", "DH");

  /** why no adapter is made for f, null if one is: the arguments must be in general registers or on the stack in
   *  their order after the return address, the result in a general register, in ST0 (x87) or in EDX:EAX */
  /** the variadic words a _call adapter passes on: a format reads at most this many */
  static final int VA_WORDS = 32;
  /** the variadic words of the fixed-arity adapters, id_call0 .. id_call<VA_FIXED> */
  static final int VA_FIXED = 8;

  /** the stack bytes f removes as Ghidra knows them; -1 when it does not (UNKNOWN or INVALID: a base imported
   *  without analysis, the journal replayed) - a number never taken for a purge */
  static int purgeKnown(Function f) {
    int p = f.getStackPurgeSize();
    return p == Function.UNKNOWN_STACK_DEPTH_CHANGE || p == Function.INVALID_STACK_DEPTH_CHANGE || p < 0 ? -1 : p;
  }

  String adapterProblem(Function f) {
    // a variadic function's caller removes the arguments (it alone knows how many); only a purge Ghidra knows to be
    // more than 0 says otherwise
    if (f.hasVarArgs() && purgeKnown(f) > 0) return "variadic, yet it removes its stack arguments";
    int next = 4;
    for (Parameter p : f.getParameters()) {
      VariableStorage vs = p.getVariableStorage();
      if (vs.isRegisterStorage() && GPR32.contains(reg32(vs.getRegister().getName()))) continue;
      if (!vs.isStackStorage()) return p.getName() + " in " + vs;
      if (vs.getStackOffset() != next) return p.getName() + " at " + vs + ", not after the stack arguments before it";
      next += 4 * Math.max(1, (p.getLength() + 3) / 4);
    }
    VariableStorage rs = f.getReturn().getVariableStorage();
    if (f.getReturnType() instanceof VoidDataType || rs.isVoidStorage()) return null;
    if (rs.isRegisterStorage()) {
      String r = rs.getRegister().getName().toUpperCase();
      return GPR32.contains(reg32(r)) || r.equals("ST0") ? null : "the result in " + rs;
    }
    return edxEax(rs) ? null : "the result in " + rs;
  }

  static boolean edxEax(VariableStorage rs) {
    List<Register> rr = rs.getRegisters();
    return rr != null && rr.size() == 2 && rr.get(0).getName().equals("EDX") && rr.get(1).getName().equals("EAX");
  }

  /** for a function with register arguments (custom storage), x86 MSVC inline assembly:
   *  - id_call(args...): __cdecl, callable from C++; saves EBX/ESI/EDI/EBP, puts each argument where the function
   *    takes it (register or stack), calls it, takes the result from its register;
   *  - RT_HOOK_id(impl): a macro defining id_hook, a naked thunk to put where the game calls the function: it saves
   *    every register but the result's, passes the arguments to impl (__cdecl, the same order), puts impl's result in
   *    the result's register and returns with the function's own stack purge.
   *  A high byte (AH...) is moved as a byte; a result in ST0 or EDX:EAX is where __cdecl has it already. A function
   *  adapterProblem refuses gets a comment saying why instead */
  String adapters(Function f, String id) {
    String problem = adapterProblem(f);
    if (problem != null) return "// " + id + ": no adapters - " + problem + "\n";
    Parameter[] ps = f.getParameters();
    VariableStorage rs = f.getReturn().getVariableStorage();
    boolean isVoid = f.getReturnType() instanceof VoidDataType || rs.isVoidStorage();
    String ret = isVoid ? "void" : f.getReturnType().getDisplayName();
    String retName = !isVoid && rs.isRegisterStorage() ? rs.getRegister().getName().toUpperCase() : null;
    // an x87 result wider than a double (float10): the header's float10 is a 10-byte struct, which __cdecl returns
    // through a hidden pointer - C++ sees the ST0 value as a double (MSVC's long double is 8 bytes too)
    if ("ST0".equals(retName) && f.getReturnType().getLength() > 8) ret = "double";
    boolean inEax = isVoid || retName == null || retName.equals("ST0");  // also ST0, EDX:EAX: __cdecl's own place
    boolean retHigh = retName != null && HIGH_BYTE.contains(retName);
    String retReg = inEax ? "eax" : reg32(retName);
    int purge = Math.max(0, purgeKnown(f));  // unknown: 0 (a variadic function's caller removes its arguments)
    StringBuilder decl = new StringBuilder();
    List<int[]> slots = new ArrayList<>();  // per argument: {cdecl offset of the wrapper's argument, dwords, stack?}
    List<String> regOf = new ArrayList<>();
    List<String> highOf = new ArrayList<>();  // the high byte register (ah...) an argument is in, or null
    int off = 0;
    for (int i = 0; i < ps.length; i++) {
      if (i > 0) decl.append(", ");
      decl.append(ps[i].getDataType().getDisplayName()).append(" a").append(i);
      int dw = Math.max(1, (ps[i].getLength() + 3) / 4);
      VariableStorage vs = ps[i].getVariableStorage();
      boolean reg = vs.isRegisterStorage();
      slots.add(new int[] { off, dw, reg ? 0 : 1 });
      regOf.add(reg ? reg32(vs.getRegister().getName()) : null);
      String rn = reg ? vs.getRegister().getName().toUpperCase() : "";
      highOf.add(HIGH_BYTE.contains(rn) ? rn.toLowerCase() : null);
      off += 4 * dw;
    }
    // a variadic function (fmt, ...): _call takes `...` and passes on up to VA_WORDS words of its caller's stack after
    // the fixed arguments - no more than the stack holds below its top (the function reads as many as its format
    // asks); impl gets one more argument, `char * va`, the game's variadic words (a va_list)
    boolean va = f.hasVarArgs();
    String args = decl.length() == 0 ? (va ? "..." : "void") : decl + (va ? ", ..." : "");
    String implArgs = va ? (decl.length() == 0 ? "char * va" : decl + ", char * va")
        : (decl.length() == 0 ? "void" : decl.toString());
    int stackDw = 0;
    for (int[] s : slots) if (s[2] == 1) stackDw += s[1];
    StringBuilder c = new StringBuilder();
    c.append("static void *const ").append(id).append("_target = reinterpret_cast<void *>(").append(h(f.getEntryPoint())).append(");\n");
    // a variadic function also gets id_call0 .. id_call<VA_FIXED>: exactly that many variadic words, pushed as the
    // game's callers push them - no copy of the caller's stack (a loop the original's call has not)
    for (int fixed = -1; fixed <= (va ? VA_FIXED : -1); fixed++) {
      String name = id + "_call" + (fixed < 0 ? "" : String.valueOf(fixed));
      c.append("__declspec(naked) static ").append(ret).append(" __cdecl ").append(name).append("(").append(args).append(") {\n  __asm {\n");
      c.append("    push ebx\n    push esi\n    push edi\n    push ebp\n    mov ebp, esp\n");  // args at [ebp + 20 + off]
      if (va && fixed < 0) {  // the variadic block: VA_WORDS words, of which only those the caller's stack holds
        // below its top (the TEB's StackBase, FS:[4]) are copied - a call with no variadic words near the top reads
        // nothing past it
        c.append("    sub esp, ").append(4 * VA_WORDS).append("\n");
        c.append("    mov ecx, dword ptr fs:[4]\n    lea esi, [ebp + ").append(20 + off).append("]\n");
        c.append("    sub ecx, esi\n    shr ecx, 2\n    mov eax, ").append(VA_WORDS).append("\n    cmp ecx, eax\n");
        c.append("    cmova ecx, eax\n    mov edi, esp\n    cld\n    rep movsd\n");
      }
      for (int k = fixed - 1; k >= 0; k--)  // the variadic words, above the fixed stack arguments
        c.append("    push dword ptr [ebp + ").append(20 + off + 4 * k).append("]\n");
      for (int i = ps.length - 1; i >= 0; i--) {
        if (slots.get(i)[2] != 1) continue;
        for (int k = slots.get(i)[1] - 1; k >= 0; k--) c.append("    push dword ptr [ebp + ").append(20 + slots.get(i)[0] + 4 * k).append("]\n");
      }
      String ebpArg = null;
      for (int i = 0; i < ps.length; i++) {
        if (slots.get(i)[2] == 1) continue;
        String r = regOf.get(i);
        if (r.equals("ebp")) { ebpArg = "[ebp + " + (20 + slots.get(i)[0]) + "]"; continue; }
        if (highOf.get(i) != null) {  // the argument's low byte into the high byte register
          c.append("    mov ").append(highOf.get(i)).append(", byte ptr [ebp + ").append(20 + slots.get(i)[0]).append("]\n");
          continue;
        }
        c.append("    mov ").append(r).append(", dword ptr [ebp + ").append(20 + slots.get(i)[0]).append("]\n");
      }
      if (ebpArg != null) c.append("    mov ebp, dword ptr ").append(ebpArg).append("\n");
      c.append("    call dword ptr [").append(id).append("_target]\n");
      int callerDw = stackDw + (va ? (fixed < 0 ? VA_WORDS : fixed) : 0);
      if (purge == 0 && callerDw > 0) c.append("    add esp, ").append(4 * callerDw).append("\n");
      if (retHigh) c.append("    movzx eax, ").append(retName.toLowerCase()).append("\n");
      else if (!inEax) c.append("    mov eax, ").append(retReg).append("\n");
      c.append("    pop ebp\n    pop edi\n    pop esi\n    pop ebx\n    ret\n  }\n}\n");
    }
    // the hook thunk, as a macro: impl is the user's function
    List<String> keep = new ArrayList<>(List.of("eax", "ecx", "edx", "ebx", "esi", "edi"));
    if (!isVoid && retName == null) { keep.remove("eax"); keep.remove("edx"); }  // EDX:EAX
    else if (!isVoid && !retName.equals("ST0")) keep.remove(retReg);
    StringBuilder m = new StringBuilder();
    m.append("#define RT_HOOK_").append(id).append("(impl) \\\n  __declspec(naked) static void ").append(id).append("_hook() { \\\n");
    m.append("    __asm push ebp __asm mov ebp, esp \\\n");  // the game's stack arguments at [ebp + 8 + ...]
    for (String r : keep) m.append("    __asm push ").append(r).append(" \\\n");
    int stackOff = 8, pushed = 0;
    Map<Integer, Integer> stackAt = new HashMap<>();
    for (int i = 0; i < ps.length; i++) if (slots.get(i)[2] == 1) { stackAt.put(i, stackOff); stackOff += 4 * slots.get(i)[1]; }
    if (va) {  // impl's last argument: the address of the game's variadic words, after its fixed stack arguments
      m.append("    __asm push ebp \\\n    __asm add dword ptr [esp], ").append(stackOff).append(" \\\n");
      pushed++;
    }
    for (int i = ps.length - 1; i >= 0; i--) {
      if (slots.get(i)[2] == 1) {
        for (int k = slots.get(i)[1] - 1; k >= 0; k--) m.append("    __asm push dword ptr [ebp + ").append(stackAt.get(i) + 4 * k).append("] \\\n");
        pushed += slots.get(i)[1];
      }
      else {
        String r = regOf.get(i);
        m.append(r.equals("ebp") ? "    __asm push dword ptr [ebp] \\\n" : "    __asm push " + r + " \\\n");
        if (highOf.get(i) != null) m.append("    __asm shr dword ptr [esp], 8 \\\n");  // AH... as the low byte
        pushed++;
      }
    }
    m.append("    __asm call impl \\\n");
    if (pushed > 0) m.append("    __asm add esp, ").append(4 * pushed).append(" \\\n");
    if (retHigh) m.append("    __asm mov ").append(retName.toLowerCase()).append(", al \\\n");
    // EBP: the frame's saved EBP is what the epilogue pops - the result goes there
    else if (retReg.equals("ebp")) m.append("    __asm mov dword ptr [ebp], eax \\\n");
    else if (!inEax) m.append("    __asm mov ").append(retReg).append(", eax \\\n");
    List<String> rev = new ArrayList<>(keep);
    Collections.reverse(rev);
    for (String r : rev) m.append("    __asm pop ").append(r).append(" \\\n");
    m.append("    __asm pop ebp \\\n    __asm ret ").append(purge).append(" \\\n  }\n");
    return "// " + id + ": " + ret + " " + id + "_call(" + args + ") calls it from C++; RT_HOOK_" + id
        + "(impl) defines " + id + "_hook, which the game can call instead (impl: " + ret + " __cdecl impl(" + implArgs + "))"
        + (va ? "; variadic: _call passes on up to " + VA_WORDS + " words after the fixed arguments (no more than its"
            + " caller's stack holds), " + id + "_call0 .. " + id + "_call" + VA_FIXED
            + " exactly that many, impl's va is the game's" : "")
        + "\n"
        + c + m;
  }

  // ---------- indirect call-site signatures (Ghidra's Override Signature) ----------
  Instruction indirectCall(Address at) {
    Instruction i = currentProgram.getListing().getInstructionAt(at);
    if (i == null || !i.getFlowType().isCall() || !i.getFlowType().isComputed())
      throw new IllegalArgumentException("callsig: expected an indirect CALL instruction at " + h(at));
    if (currentProgram.getFunctionManager().getFunctionContaining(at) == null)
      throw new IllegalArgumentException("callsig: no containing function at " + h(at));
    return i;
  }

  List<Symbol> callOverrides(Function f, Address at) {
    List<Symbol> out = new ArrayList<>();
    Namespace ns = HighFunction.findOverrideSpace(f);
    if (ns == null) return out;
    for (Symbol s : currentProgram.getSymbolTable().getSymbols(at))
      if (s.getSymbolType() == SymbolType.LABEL && s.getName().startsWith("prt_") && ns.equals(s.getParentNamespace()))
        out.add(s);
    return out;
  }

  String callPrototype(FunctionSignature sig) throws Exception {
    return callPrototype(sig, null);
  }
  String callPrototype(FunctionSignature sig, String convention) throws Exception {
    // Override types have hashed internal names. Use a stable, valid C name in reports and journals.
    FunctionDefinitionDataType copy = new FunctionDefinitionDataType("callsite", currentProgram.getDataTypeManager());
    copy.setArguments(sig.getArguments()); copy.setReturnType(sig.getReturnType());
    copy.setCallingConvention(convention == null ? baseConv(sig.getCallingConventionName()) : convention); copy.setVarArgs(sig.hasVarArgs());
    return copy.getPrototypeString(true);
  }

  JsonObject callSiteInfo(Instruction i) throws Exception {
    Function f = currentProgram.getFunctionManager().getFunctionContaining(i.getAddress());
    JsonObject o = new JsonObject();
    o.addProperty("address", h(i.getAddress())); o.addProperty("instruction", i.toString());
    o.addProperty("function", f.getName(true)); o.addProperty("entry", h(f.getEntryPoint()));
    List<Symbol> syms = callOverrides(f, i.getAddress());
    o.addProperty("override_count", syms.size());
    if (syms.size() == 1) {
      DataTypeSymbol ds = HighFunctionDBUtil.readOverride(syms.get(0));
      if (ds != null && ds.getDataType() instanceof FunctionSignature sig)
        o.addProperty("override", callPrototype(sig));
      else o.addProperty("override_error", "unreadable override type");
    }
    else if (syms.size() > 1) o.addProperty("override_error", "multiple overrides: clear or replace explicitly");
    return o;
  }

  void flushDecompilers() {
    regCache.clear();
    reqKeepsRegs = reqKeepsAnswers = false;
    decomp.flushCache();
    if (decompHigh != null) decompHigh.flushCache();
    synchronized (abiPool) { for (DecompInterface di : abiPool) di.flushCache(); }
  }

  class VerificationRejected extends Exception {
    final JsonObject details;
    VerificationRejected(JsonObject details) { super("call-site verification rejected the change"); this.details = details; }
  }

  JsonElement writeCallSignature(JsonObject a) throws Exception {
    try { return write("callsig", () -> callSignature(a)); }
    catch (VerificationRejected e) {
      // A batch owns its item's transaction. Propagate so that batch rolls it back too.
      if (inBatch) throw e;
      flushDecompilers(); // write() has now rolled the transaction back; discard the rejected decompilation.
      JsonObject out = callSiteInfo(indirectCall(addr(a, "at")));
      out.addProperty("changed", false); out.addProperty("rolled_back", true);
      out.add("verification", e.details);
      return out;
    }
    catch (Exception e) { if (!inBatch) flushDecompilers(); throw e; }
  }

  /** {items: [{at, prototype}], timeout} - several overrides in one function, verified together: one call fixed
   *  while its neighbours keep the decompiler's guessed purge can leave the stack off (an unaff_ in the SEH
   *  epilogue) that the whole set clears. All applied, the function compared once; worse - all rolled back */
  JsonElement writeCallGroup(JsonObject a) throws Exception {
    JsonArray items = a.getAsJsonArray("items");
    if (items == null || items.isEmpty()) throw new IllegalArgumentException("callsig_group: items");
    Function f = currentProgram.getFunctionManager().getFunctionContaining(addr(items.get(0).getAsJsonObject(), "at"));
    for (JsonElement e : items)
      if (f == null || !f.equals(currentProgram.getFunctionManager().getFunctionContaining(addr(e.getAsJsonObject(), "at"))))
        throw new IllegalArgumentException("callsig_group: every call in one function");
    int timeout = limit(a, "timeout", 60);
    try {
      return write("callsig_group", () -> {
        JsonObject before = callQuality(f, timeout);
        if (!before.get("decompiled").getAsBoolean()) {
          JsonObject v = new JsonObject(); v.addProperty("status", "rejected");
          v.addProperty("reason", "baseline decompilation unavailable"); v.add("before", before);
          throw new VerificationRejected(v);
        }
        JsonArray done = new JsonArray();
        for (JsonElement e : items) {
          JsonObject s = e.getAsJsonObject().deepCopy();
          s.addProperty("replace", true);
          s.remove("verify");
          done.add(callSignature(s));
        }
        flushDecompilers();
        JsonObject after = callQuality(f, timeout);
        String problem = qualityProblem(before, after);
        JsonObject v = new JsonObject(); v.add("before", before); v.add("after", after);
        v.addProperty("status", problem == null ? "accepted" : "rejected");
        if (problem != null) { v.addProperty("reason", problem); throw new VerificationRejected(v); }
        JsonObject o = new JsonObject();
        o.addProperty("function", f.getName(true)); o.addProperty("applied", items.size());
        o.add("verification", v); o.add("items", done);
        return o;
      });
    }
    catch (VerificationRejected e) {
      flushDecompilers();
      JsonObject out = new JsonObject();
      out.addProperty("function", f.getName(true)); out.addProperty("rolled_back", true); out.add("verification", e.details);
      return out;
    }
  }

  static int occurrences(String text, String regex) {
    int n = 0;
    for (java.util.regex.Matcher m = Pattern.compile(regex).matcher(text); m.find(); ) n++;
    return n;
  }

  JsonObject callQuality(Function f, int timeout) {
    JsonObject q = new JsonObject();
    DecompileResults res = decomp.decompileFunction(f, timeout, TaskMonitor.DUMMY);
    boolean ok = res.decompileCompleted() && res.getDecompiledFunction() != null;
    q.addProperty("decompiled", ok);
    String c = ok ? res.getDecompiledFunction().getC() : "";
    String messages = res.getErrorMessage() == null ? "" : res.getErrorMessage();
    q.addProperty("unaff", occurrences(c, "\\bunaff_[A-Za-z0-9_]+\\b"));
    q.addProperty("in", occurrences(c, "\\bin_[A-Za-z0-9_]+\\b"));
    int warnings = 0, stack = 0;
    for (String line : (c + "\n" + messages).split("\n")) {
      String low = line.toLowerCase(Locale.ROOT);
      if (low.contains("warning") || low.contains("error")) {
        warnings++;
        if (low.contains("stack") || low.contains("extrapop")) stack++;
      }
    }
    q.addProperty("warnings", warnings); q.addProperty("stack_warnings", stack);
    if (!ok) q.addProperty("error", messages);
    return q;
  }

  static String qualityProblem(JsonObject before, JsonObject after) {
    if (!before.get("decompiled").getAsBoolean()) return "baseline decompilation unavailable";
    if (!after.get("decompiled").getAsBoolean()) return "decompilation failed after override";
    for (String k : List.of("unaff", "in", "warnings", "stack_warnings"))
      if (after.get(k).getAsInt() > before.get(k).getAsInt()) return k + " increased";
    return null;
  }

  /** the database already holds this override (or its absence): journal it unless the journal's last word on the
   *  call says the same - an apply --journal over edits made without one must still capture them */
  void journalCallsite(Address at, String canonical) throws IOException {
    if (journal == null || !logging) return;
    Path file = journalSibling("_callsites.csv");
    String key = h(at) + ",", line = key + csv(canonical), last = canonical.isEmpty() ? line : null;
    if (Files.exists(file))
      for (String ln : Files.readAllLines(file, StandardCharsets.UTF_8)) if (ln.startsWith(key)) last = ln;
    for (String[] p : pending) if (p[0].equals(file.toString()) && p[2].startsWith(key)) last = p[2];
    if (!line.equals(last)) journalLine(file, "address,prototype", line);
  }

  /** {at (an indirect call), to (the function it reaches)} - a call through a pointer whose only value the code shows
   *  (a callback global stored once): a computed-call reference to the function, so callers/xrefs see the edge, and
   *  the function's own prototype as the call's override when it is a plain __stdcall/__cdecl/__thiscall one.
   *  Journaled as "address,callref,<to>" (the override goes to the callsite journal as usual) */
  JsonElement callRef(JsonObject a) throws Exception {
    Address at = addr(a, "at"), to = addr(a, "to");
    Instruction i = indirectCall(at);
    Function g = currentProgram.getFunctionManager().getFunctionAt(to);
    if (g == null) throw new IllegalArgumentException("callref: no function at " + h(to));
    ReferenceManager rm = currentProgram.getReferenceManager();
    boolean has = false;
    for (Reference r : rm.getReferencesFrom(at)) if (r.getToAddress().equals(to)) has = true;
    if (!has) rm.addMemoryReference(at, to, RefType.COMPUTED_CALL, SourceType.USER_DEFINED, 0);
    log(at, "callref", h(to), "");
    JsonObject o = new JsonObject();
    o.addProperty("at", h(at)); o.addProperty("to", h(to)); o.addProperty("callee", g.getName(true)); o.addProperty("changed", !has);
    String cc = baseConv(g.getCallingConventionName());
    if (("__stdcall".equals(cc) || "__cdecl".equals(cc) || "__thiscall".equals(cc)) && !g.hasVarArgs() && !g.hasCustomVariableStorage()) {
      JsonObject s = new JsonObject();
      s.addProperty("at", h(at)); s.addProperty("prototype", callPrototype(g.getSignature())); s.addProperty("replace", true);
      o.add("override", callSignature(s));
    }
    else o.addProperty("override", "none: the callee's prototype is " + (cc == null ? "unknown" : cc) + (g.hasCustomVariableStorage() ? " with custom storage" : ""));
    return o;
  }

  JsonElement callSignature(JsonObject a) throws Exception {
    Address at = addr(a, "at");
    Instruction i = indirectCall(at);
    JsonObject before = callSiteInfo(i);
    boolean clear = a.has("clear") && a.get("clear").getAsBoolean();
    if (!clear && !a.has("prototype")) return before;
    if (clear && a.has("prototype")) throw new IllegalArgumentException("callsig: prototype or clear, not both");
    if (currentProgram.getDefaultPointerSize() != 4 || !currentProgram.getLanguageID().toString().startsWith("x86:"))
      throw new IllegalArgumentException("callsig: currently supports x86 32-bit programs only");
    Function f = currentProgram.getFunctionManager().getFunctionContaining(at);
    FunctionDefinitionDataType sig = null;
    String canonical = "";
    if (!clear) {
      String text = C_COMMENT.matcher(str(a, "prototype", "")).replaceAll(" ").replaceAll("\\s+", " ").trim();
      java.util.regex.Matcher cm = CONVENTION.matcher(text);
      if (!cm.find()) throw new IllegalArgumentException("callsig: specify __stdcall, __cdecl or __thiscall explicitly");
      String conv = cm.group(1);
      // __thiscall: a method of the program's own class (rt vtbltype), this in ECX
      if ((!conv.equals("__stdcall") && !conv.equals("__cdecl") && !conv.equals("__thiscall")) || cm.find() || text.contains("@")
          || USERCALL.matcher(text).find())
        throw new IllegalArgumentException("callsig: only a fixed __stdcall, __cdecl or __thiscall prototype is supported");
      text = parserText(text);
      java.util.regex.Matcher nm = PROTO_NAME.matcher(text);
      if (!nm.find()) throw new IllegalArgumentException("callsig: <return type> <name>(<arguments>)");
      text = text.substring(0, nm.start(1)).stripTrailing() + " callsite" + text.substring(nm.end(1));
      importTypesIn(text);
      sig = new FunctionSignatureParser(currentProgram.getDataTypeManager(), picker).parse(null, text);
      if (sig.hasVarArgs()) throw new IllegalArgumentException("callsig: variadic overrides are not supported");
      sig.setCallingConvention(conv);
      for (ParameterDefinition p : sig.getArguments())
        if (p.getDataType().getLength() <= 0) throw new IllegalArgumentException("callsig: fixed-size arguments required");
      canonical = callPrototype(sig);
      if (before.has("override") && before.get("override").getAsString().equals(canonical)) {
        journalCallsite(at, canonical); before.addProperty("changed", false); return before;
      }
      if (before.get("override_count").getAsInt() > 0 && !(a.has("replace") && a.get("replace").getAsBoolean()))
        throw new IllegalArgumentException("callsig: override exists; inspect it or pass replace=true / --replace");
    }
    if (clear && before.get("override_count").getAsInt() == 0) {
      journalCallsite(at, ""); before.addProperty("changed", false); return before;
    }
    boolean verify = a.has("verify") && a.get("verify").getAsBoolean();
    int verifyTimeout = limit(a, "timeout", 60);
    JsonObject metricsBefore = verify ? callQuality(f, verifyTimeout) : null;
    if (verify && !metricsBefore.get("decompiled").getAsBoolean()) {
      JsonObject v = new JsonObject(); v.addProperty("status", "rejected");
      v.addProperty("reason", "baseline decompilation unavailable"); v.add("before", metricsBefore);
      throw new VerificationRejected(v);
    }
    // Remove only this call's markers in its owner's override namespace. Do not touch function signatures or IAT types.
    List<DataTypeSymbol> old = new ArrayList<>();
    for (Symbol s : callOverrides(f, at)) {
      DataTypeSymbol ds = HighFunctionDBUtil.readOverride(s);
      if (ds != null) old.add(ds);
      if (!s.delete()) throw new IllegalStateException("callsig: could not remove old override");
    }
    if (!clear) HighFunctionDBUtil.writeOverride(f, at, sig);
    for (DataTypeSymbol ds : old) ds.cleanupUnusedOverride();
    flushDecompilers();
    JsonObject verification = null;
    if (verify) {
      JsonObject metricsAfter = callQuality(f, verifyTimeout);
      String problem = qualityProblem(metricsBefore, metricsAfter);
      verification = new JsonObject(); verification.add("before", metricsBefore); verification.add("after", metricsAfter);
      verification.addProperty("status", problem == null ? "accepted" : "rejected");
      if (problem != null) { verification.addProperty("reason", problem); throw new VerificationRejected(verification); }
    }
    if (journal != null) journalLine(journalSibling("_callsites.csv"), "address,prototype", h(at) + "," + csv(canonical));
    JsonObject result = callSiteInfo(i);
    result.addProperty("changed", true);
    result.add("before", before);
    if (verification != null) result.add("verification", verification);
    return result;
  }

  // COM recognition requires an interface identity as well as the vtable/this relationship.
  // The same instruction shape occurs in ordinary C++ virtual calls, including __thiscall.
  static class ComMethod {
    final String name, returnType, source; final int argc, words; final FunctionSignature signature;
    String convention = "__stdcall";
    ComMethod(String n, int a, String r, String s, FunctionSignature sig) {
      name=n; argc=a; returnType=r; source=s; signature=sig;
      int w = 0;
      if (sig != null) for (ParameterDefinition p : sig.getArguments()) w += Math.max(1, (p.getDataType().getLength() + 3) / 4);
      words = sig == null ? a : w;
    }
  }
  static void addCom(Map<String, List<ComMethod>> m, String iface, String spec) {
    List<ComMethod> ms = new ArrayList<>();
    for (String entry : spec.split(" ")) {
      String[] p = entry.split(":"); ms.add(new ComMethod(p[0], Integer.parseInt(p[1]), p[2], "SDK fallback (32-bit slots)", null));
    }
    m.put(iface, ms);
  }
  static Map<String, List<ComMethod>> comFallbacks() {
    Map<String, List<ComMethod>> m = new LinkedHashMap<>();
    // METHOD_TABLES: names/argument counts incl. this, not copied declarations. Windows SDK 10.0.26100.0;
    // ID3DX*: Microsoft.DXSDK.D3DX 9.29.952.8 (June 2010 ABI). All parameters here occupy one x86 stack word.
    // Any COM object: --iface IUnknown settles only slots 0..2 (+0/+4/+8); later slots stay unproved.
    addCom(m, "IUnknown", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4");
    addCom(m, "IDirect3DDevice9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 TestCooperativeLevel:1:undefined4 GetAvailableTextureMem:1:undefined4 EvictManagedResources:1:undefined4 GetDirect3D:2:undefined4 GetDeviceCaps:2:undefined4 GetDisplayMode:3:undefined4 GetCreationParameters:2:undefined4 SetCursorProperties:4:undefined4 SetCursorPosition:4:void ShowCursor:2:undefined4 CreateAdditionalSwapChain:3:undefined4 GetSwapChain:3:undefined4 GetNumberOfSwapChains:1:undefined4 Reset:2:undefined4 Present:5:undefined4 GetBackBuffer:5:undefined4 GetRasterStatus:3:undefined4 SetDialogBoxMode:2:undefined4 SetGammaRamp:4:void GetGammaRamp:3:void CreateTexture:9:undefined4 CreateVolumeTexture:10:undefined4 CreateCubeTexture:8:undefined4 CreateVertexBuffer:7:undefined4 CreateIndexBuffer:7:undefined4 CreateRenderTarget:9:undefined4 CreateDepthStencilSurface:9:undefined4 UpdateSurface:5:undefined4 UpdateTexture:3:undefined4 GetRenderTargetData:3:undefined4 GetFrontBufferData:3:undefined4 StretchRect:6:undefined4 ColorFill:4:undefined4 CreateOffscreenPlainSurface:7:undefined4 SetRenderTarget:3:undefined4 GetRenderTarget:3:undefined4 SetDepthStencilSurface:2:undefined4 GetDepthStencilSurface:2:undefined4 BeginScene:1:undefined4 EndScene:1:undefined4 Clear:7:undefined4 SetTransform:3:undefined4 GetTransform:3:undefined4 MultiplyTransform:3:undefined4 SetViewport:2:undefined4 GetViewport:2:undefined4 SetMaterial:2:undefined4 GetMaterial:2:undefined4 SetLight:3:undefined4 GetLight:3:undefined4 LightEnable:3:undefined4 GetLightEnable:3:undefined4 SetClipPlane:3:undefined4 GetClipPlane:3:undefined4 SetRenderState:3:undefined4 GetRenderState:3:undefined4 CreateStateBlock:3:undefined4 BeginStateBlock:1:undefined4 EndStateBlock:2:undefined4 SetClipStatus:2:undefined4 GetClipStatus:2:undefined4 GetTexture:3:undefined4 SetTexture:3:undefined4 GetTextureStageState:4:undefined4 SetTextureStageState:4:undefined4 GetSamplerState:4:undefined4 SetSamplerState:4:undefined4 ValidateDevice:2:undefined4 SetPaletteEntries:3:undefined4 GetPaletteEntries:3:undefined4 SetCurrentTexturePalette:2:undefined4 GetCurrentTexturePalette:2:undefined4 SetScissorRect:2:undefined4 GetScissorRect:2:undefined4 SetSoftwareVertexProcessing:2:undefined4 GetSoftwareVertexProcessing:1:undefined4 SetNPatchMode:2:undefined4 GetNPatchMode:1:float DrawPrimitive:4:undefined4 DrawIndexedPrimitive:7:undefined4 DrawPrimitiveUP:5:undefined4 DrawIndexedPrimitiveUP:9:undefined4 ProcessVertices:7:undefined4 CreateVertexDeclaration:3:undefined4 SetVertexDeclaration:2:undefined4 GetVertexDeclaration:2:undefined4 SetFVF:2:undefined4 GetFVF:2:undefined4 CreateVertexShader:3:undefined4 SetVertexShader:2:undefined4 GetVertexShader:2:undefined4 SetVertexShaderConstantF:4:undefined4 GetVertexShaderConstantF:4:undefined4 SetVertexShaderConstantI:4:undefined4 GetVertexShaderConstantI:4:undefined4 SetVertexShaderConstantB:4:undefined4 GetVertexShaderConstantB:4:undefined4 SetStreamSource:5:undefined4 GetStreamSource:5:undefined4 SetStreamSourceFreq:3:undefined4 GetStreamSourceFreq:3:undefined4 SetIndices:2:undefined4 GetIndices:2:undefined4 CreatePixelShader:3:undefined4 SetPixelShader:2:undefined4 GetPixelShader:2:undefined4 SetPixelShaderConstantF:4:undefined4 GetPixelShaderConstantF:4:undefined4 SetPixelShaderConstantI:4:undefined4 GetPixelShaderConstantI:4:undefined4 SetPixelShaderConstantB:4:undefined4 GetPixelShaderConstantB:4:undefined4 DrawRectPatch:4:undefined4 DrawTriPatch:4:undefined4 DeletePatch:2:undefined4 CreateQuery:3:undefined4");
    addCom(m, "IDirect3DSurface9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 SetPrivateData:5:undefined4 GetPrivateData:4:undefined4 FreePrivateData:2:undefined4 SetPriority:2:undefined4 GetPriority:1:undefined4 PreLoad:1:void GetType:1:undefined4 GetContainer:3:undefined4 GetDesc:2:undefined4 LockRect:4:undefined4 UnlockRect:1:undefined4 GetDC:2:undefined4 ReleaseDC:2:undefined4");
    addCom(m, "IDirect3DVertexBuffer9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 SetPrivateData:5:undefined4 GetPrivateData:4:undefined4 FreePrivateData:2:undefined4 SetPriority:2:undefined4 GetPriority:1:undefined4 PreLoad:1:void GetType:1:undefined4 Lock:5:undefined4 Unlock:1:undefined4 GetDesc:2:undefined4");
    addCom(m, "IDirect3DIndexBuffer9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 SetPrivateData:5:undefined4 GetPrivateData:4:undefined4 FreePrivateData:2:undefined4 SetPriority:2:undefined4 GetPriority:1:undefined4 PreLoad:1:void GetType:1:undefined4 Lock:5:undefined4 Unlock:1:undefined4 GetDesc:2:undefined4");
    addCom(m, "IDirect3DTexture9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 SetPrivateData:5:undefined4 GetPrivateData:4:undefined4 FreePrivateData:2:undefined4 SetPriority:2:undefined4 GetPriority:1:undefined4 PreLoad:1:void GetType:1:undefined4 SetLOD:2:undefined4 GetLOD:1:undefined4 GetLevelCount:1:undefined4 SetAutoGenFilterType:2:undefined4 GetAutoGenFilterType:1:undefined4 GenerateMipSubLevels:1:void GetLevelDesc:3:undefined4 GetSurfaceLevel:3:undefined4 LockRect:5:undefined4 UnlockRect:2:undefined4 AddDirtyRect:2:undefined4");
    addCom(m, "IDirect3DBaseTexture9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 SetPrivateData:5:undefined4 GetPrivateData:4:undefined4 FreePrivateData:2:undefined4 SetPriority:2:undefined4 GetPriority:1:undefined4 PreLoad:1:void GetType:1:undefined4 SetLOD:2:undefined4 GetLOD:1:undefined4 GetLevelCount:1:undefined4 SetAutoGenFilterType:2:undefined4 GetAutoGenFilterType:1:undefined4 GenerateMipSubLevels:1:void");
    addCom(m, "IDirect3DResource9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 SetPrivateData:5:undefined4 GetPrivateData:4:undefined4 FreePrivateData:2:undefined4 SetPriority:2:undefined4 GetPriority:1:undefined4 PreLoad:1:void GetType:1:undefined4");
    addCom(m, "IDirect3DQuery9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 GetType:1:undefined4 GetDataSize:1:undefined4 Issue:2:undefined4 GetData:4:undefined4");
    addCom(m, "IDirect3DStateBlock9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 Capture:1:undefined4 Apply:1:undefined4");
    addCom(m, "IDirectSoundBuffer", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetCaps:2:undefined4 GetCurrentPosition:3:undefined4 GetFormat:4:undefined4 GetVolume:2:undefined4 GetPan:2:undefined4 GetFrequency:2:undefined4 GetStatus:2:undefined4 Initialize:3:undefined4 Lock:8:undefined4 Play:4:undefined4 SetCurrentPosition:2:undefined4 SetFormat:2:undefined4 SetVolume:2:undefined4 SetPan:2:undefined4 SetFrequency:2:undefined4 Stop:1:undefined4 Unlock:5:undefined4 Restore:1:undefined4");
    addCom(m, "IDirectSoundBuffer8", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetCaps:2:undefined4 GetCurrentPosition:3:undefined4 GetFormat:4:undefined4 GetVolume:2:undefined4 GetPan:2:undefined4 GetFrequency:2:undefined4 GetStatus:2:undefined4 Initialize:3:undefined4 Lock:8:undefined4 Play:4:undefined4 SetCurrentPosition:2:undefined4 SetFormat:2:undefined4 SetVolume:2:undefined4 SetPan:2:undefined4 SetFrequency:2:undefined4 Stop:1:undefined4 Unlock:5:undefined4 Restore:1:undefined4 SetFX:4:undefined4 AcquireResources:4:undefined4 GetObjectInPath:5:undefined4");
    addCom(m, "IDirectInputDevice8A", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetCapabilities:2:undefined4 EnumObjects:4:undefined4 GetProperty:3:undefined4 SetProperty:3:undefined4 Acquire:1:undefined4 Unacquire:1:undefined4 GetDeviceState:3:undefined4 GetDeviceData:5:undefined4 SetDataFormat:2:undefined4 SetEventNotification:2:undefined4 SetCooperativeLevel:3:undefined4 GetObjectInfo:4:undefined4 GetDeviceInfo:2:undefined4 RunControlPanel:3:undefined4 Initialize:4:undefined4 CreateEffect:5:undefined4 EnumEffects:4:undefined4 GetEffectInfo:3:undefined4 GetForceFeedbackState:2:undefined4 SendForceFeedbackCommand:2:undefined4 EnumCreatedEffectObjects:4:undefined4 Escape:2:undefined4 Poll:1:undefined4 SendDeviceData:5:undefined4 EnumEffectsInFile:5:undefined4 WriteEffectToFile:5:undefined4 BuildActionMap:4:undefined4 SetActionMap:4:undefined4 GetImageInfo:2:undefined4");
    addCom(m, "IDirectInputDevice8W", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetCapabilities:2:undefined4 EnumObjects:4:undefined4 GetProperty:3:undefined4 SetProperty:3:undefined4 Acquire:1:undefined4 Unacquire:1:undefined4 GetDeviceState:3:undefined4 GetDeviceData:5:undefined4 SetDataFormat:2:undefined4 SetEventNotification:2:undefined4 SetCooperativeLevel:3:undefined4 GetObjectInfo:4:undefined4 GetDeviceInfo:2:undefined4 RunControlPanel:3:undefined4 Initialize:4:undefined4 CreateEffect:5:undefined4 EnumEffects:4:undefined4 GetEffectInfo:3:undefined4 GetForceFeedbackState:2:undefined4 SendForceFeedbackCommand:2:undefined4 EnumCreatedEffectObjects:4:undefined4 Escape:2:undefined4 Poll:1:undefined4 SendDeviceData:5:undefined4 EnumEffectsInFile:5:undefined4 WriteEffectToFile:5:undefined4 BuildActionMap:4:undefined4 SetActionMap:4:undefined4 GetImageInfo:2:undefined4");
    addCom(m, "ID3DXMesh", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 DrawSubset:2:undefined4 GetNumFaces:1:undefined4 GetNumVertices:1:undefined4 GetFVF:1:undefined4 GetDeclaration:2:undefined4 GetNumBytesPerVertex:1:undefined4 GetOptions:1:undefined4 GetDevice:2:undefined4 CloneMeshFVF:5:undefined4 CloneMesh:5:undefined4 GetVertexBuffer:2:undefined4 GetIndexBuffer:2:undefined4 LockVertexBuffer:3:undefined4 UnlockVertexBuffer:1:undefined4 LockIndexBuffer:3:undefined4 UnlockIndexBuffer:1:undefined4 GetAttributeTable:3:undefined4 ConvertPointRepsToAdjacency:3:undefined4 ConvertAdjacencyToPointReps:3:undefined4 GenerateAdjacency:3:undefined4 UpdateSemantics:2:undefined4 LockAttributeBuffer:3:undefined4 UnlockAttributeBuffer:1:undefined4 Optimize:7:undefined4 OptimizeInplace:6:undefined4 SetAttributeTable:3:undefined4");
    addCom(m, "ID3DXBaseMesh", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 DrawSubset:2:undefined4 GetNumFaces:1:undefined4 GetNumVertices:1:undefined4 GetFVF:1:undefined4 GetDeclaration:2:undefined4 GetNumBytesPerVertex:1:undefined4 GetOptions:1:undefined4 GetDevice:2:undefined4 CloneMeshFVF:5:undefined4 CloneMesh:5:undefined4 GetVertexBuffer:2:undefined4 GetIndexBuffer:2:undefined4 LockVertexBuffer:3:undefined4 UnlockVertexBuffer:1:undefined4 LockIndexBuffer:3:undefined4 UnlockIndexBuffer:1:undefined4 GetAttributeTable:3:undefined4 ConvertPointRepsToAdjacency:3:undefined4 ConvertAdjacencyToPointReps:3:undefined4 GenerateAdjacency:3:undefined4 UpdateSemantics:2:undefined4");
    addCom(m, "ID3DXEffect", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDesc:2:undefined4 GetParameterDesc:3:undefined4 GetTechniqueDesc:3:undefined4 GetPassDesc:3:undefined4 GetFunctionDesc:3:undefined4 GetParameter:3:undefined4 GetParameterByName:3:undefined4 GetParameterBySemantic:3:undefined4 GetParameterElement:3:undefined4 GetTechnique:2:undefined4 GetTechniqueByName:2:undefined4 GetPass:3:undefined4 GetPassByName:3:undefined4 GetFunction:2:undefined4 GetFunctionByName:2:undefined4 GetAnnotation:3:undefined4 GetAnnotationByName:3:undefined4 SetValue:4:undefined4 GetValue:4:undefined4 SetBool:3:undefined4 GetBool:3:undefined4 SetBoolArray:4:undefined4 GetBoolArray:4:undefined4 SetInt:3:undefined4 GetInt:3:undefined4 SetIntArray:4:undefined4 GetIntArray:4:undefined4 SetFloat:3:undefined4 GetFloat:3:undefined4 SetFloatArray:4:undefined4 GetFloatArray:4:undefined4 SetVector:3:undefined4 GetVector:3:undefined4 SetVectorArray:4:undefined4 GetVectorArray:4:undefined4 SetMatrix:3:undefined4 GetMatrix:3:undefined4 SetMatrixArray:4:undefined4 GetMatrixArray:4:undefined4 SetMatrixPointerArray:4:undefined4 GetMatrixPointerArray:4:undefined4 SetMatrixTranspose:3:undefined4 GetMatrixTranspose:3:undefined4 SetMatrixTransposeArray:4:undefined4 GetMatrixTransposeArray:4:undefined4 SetMatrixTransposePointerArray:4:undefined4 GetMatrixTransposePointerArray:4:undefined4 SetString:3:undefined4 GetString:3:undefined4 SetTexture:3:undefined4 GetTexture:3:undefined4 GetPixelShader:3:undefined4 GetVertexShader:3:undefined4 SetArrayRange:4:undefined4 GetPool:2:undefined4 SetTechnique:2:undefined4 GetCurrentTechnique:1:undefined4 ValidateTechnique:2:undefined4 FindNextValidTechnique:3:undefined4 IsParameterUsed:3:undefined4 Begin:3:undefined4 BeginPass:2:undefined4 CommitChanges:1:undefined4 EndPass:1:undefined4 End:1:undefined4 GetDevice:2:undefined4 OnLostDevice:1:undefined4 OnResetDevice:1:undefined4 SetStateManager:2:undefined4 GetStateManager:2:undefined4 BeginParameterBlock:1:undefined4 EndParameterBlock:1:undefined4 ApplyParameterBlock:2:undefined4 DeleteParameterBlock:2:undefined4 CloneEffect:3:undefined4 SetRawValue:5:undefined4");
    addCom(m, "ID3DXBaseEffect", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDesc:2:undefined4 GetParameterDesc:3:undefined4 GetTechniqueDesc:3:undefined4 GetPassDesc:3:undefined4 GetFunctionDesc:3:undefined4 GetParameter:3:undefined4 GetParameterByName:3:undefined4 GetParameterBySemantic:3:undefined4 GetParameterElement:3:undefined4 GetTechnique:2:undefined4 GetTechniqueByName:2:undefined4 GetPass:3:undefined4 GetPassByName:3:undefined4 GetFunction:2:undefined4 GetFunctionByName:2:undefined4 GetAnnotation:3:undefined4 GetAnnotationByName:3:undefined4 SetValue:4:undefined4 GetValue:4:undefined4 SetBool:3:undefined4 GetBool:3:undefined4 SetBoolArray:4:undefined4 GetBoolArray:4:undefined4 SetInt:3:undefined4 GetInt:3:undefined4 SetIntArray:4:undefined4 GetIntArray:4:undefined4 SetFloat:3:undefined4 GetFloat:3:undefined4 SetFloatArray:4:undefined4 GetFloatArray:4:undefined4 SetVector:3:undefined4 GetVector:3:undefined4 SetVectorArray:4:undefined4 GetVectorArray:4:undefined4 SetMatrix:3:undefined4 GetMatrix:3:undefined4 SetMatrixArray:4:undefined4 GetMatrixArray:4:undefined4 SetMatrixPointerArray:4:undefined4 GetMatrixPointerArray:4:undefined4 SetMatrixTranspose:3:undefined4 GetMatrixTranspose:3:undefined4 SetMatrixTransposeArray:4:undefined4 GetMatrixTransposeArray:4:undefined4 SetMatrixTransposePointerArray:4:undefined4 GetMatrixTransposePointerArray:4:undefined4 SetString:3:undefined4 GetString:3:undefined4 SetTexture:3:undefined4 GetTexture:3:undefined4 GetPixelShader:3:undefined4 GetVertexShader:3:undefined4 SetArrayRange:4:undefined4");
    addCom(m, "IDirect3D9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 RegisterSoftwareDevice:2:undefined4 GetAdapterCount:1:undefined4 GetAdapterIdentifier:4:undefined4 GetAdapterModeCount:3:undefined4 EnumAdapterModes:5:undefined4 GetAdapterDisplayMode:3:undefined4 CheckDeviceType:6:undefined4 CheckDeviceFormat:7:undefined4 CheckDeviceMultiSampleType:7:undefined4 CheckDepthStencilMatch:6:undefined4 CheckDeviceFormatConversion:5:undefined4 GetDeviceCaps:4:undefined4 GetAdapterMonitor:2:undefined4 CreateDevice:7:undefined4");
    addCom(m, "IDirectInput8A", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 CreateDevice:4:undefined4 EnumDevices:5:undefined4 GetDeviceStatus:2:undefined4 RunControlPanel:3:undefined4 Initialize:3:undefined4 FindDevice:4:undefined4 EnumDevicesBySemantics:6:undefined4 ConfigureDevices:5:undefined4");
    addCom(m, "IDirectSound8", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 CreateSoundBuffer:4:undefined4 GetCaps:2:undefined4 DuplicateSoundBuffer:3:undefined4 SetCooperativeLevel:3:undefined4 Compact:1:undefined4 GetSpeakerConfig:2:undefined4 SetSpeakerConfig:2:undefined4 Initialize:2:undefined4 VerifyCertification:2:undefined4");
    addCom(m, "IDirectSound3DListener", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetAllParameters:2:undefined4 GetDistanceFactor:2:undefined4 GetDopplerFactor:2:undefined4 GetOrientation:3:undefined4 GetPosition:2:undefined4 GetRolloffFactor:2:undefined4 GetVelocity:2:undefined4 SetAllParameters:3:undefined4 SetDistanceFactor:3:undefined4 SetDopplerFactor:3:undefined4 SetOrientation:8:undefined4 SetPosition:5:undefined4 SetRolloffFactor:3:undefined4 SetVelocity:5:undefined4 CommitDeferredSettings:1:undefined4");
    addCom(m, "IDirectSound3DBuffer", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetAllParameters:2:undefined4 GetConeAngles:3:undefined4 GetConeOrientation:2:undefined4 GetConeOutsideVolume:2:undefined4 GetMaxDistance:2:undefined4 GetMinDistance:2:undefined4 GetMode:2:undefined4 GetPosition:2:undefined4 GetVelocity:2:undefined4 SetAllParameters:3:undefined4 SetConeAngles:4:undefined4 SetConeOrientation:5:undefined4 SetConeOutsideVolume:3:undefined4 SetMaxDistance:3:undefined4 SetMinDistance:3:undefined4 SetMode:3:undefined4 SetPosition:5:undefined4 SetVelocity:5:undefined4");
    // DirectShow and DirectX Media Streams (strmif.h, control.h, mmstream.h, amstream.h, austream.h, ddstream.h).
    // Counts are stack words with this: a double (REFTIME) or LONGLONG (STREAM_TIME) takes two
    String dispatch = "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetTypeInfoCount:2:undefined4 GetTypeInfo:4:undefined4 GetIDsOfNames:6:undefined4 Invoke:9:undefined4";
    String mediaStream = "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetMultiMediaStream:2:undefined4 GetInformation:3:undefined4 SetSameFormat:3:undefined4 AllocateSample:3:undefined4 CreateSharedSample:4:undefined4 SendEndOfStream:2:undefined4";
    addCom(m, "IGraphBuilder", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 AddFilter:3:undefined4 RemoveFilter:2:undefined4 EnumFilters:2:undefined4 FindFilterByName:3:undefined4 ConnectDirect:4:undefined4 Reconnect:2:undefined4 Disconnect:2:undefined4 SetDefaultSyncSource:1:undefined4 Connect:3:undefined4 Render:2:undefined4 RenderFile:3:undefined4 AddSourceFilter:4:undefined4 SetLogFile:2:undefined4 Abort:1:undefined4 ShouldOperationContinue:1:undefined4");
    addCom(m, "IMediaControl", dispatch + " Run:1:undefined4 Pause:1:undefined4 Stop:1:undefined4 GetState:3:undefined4 RenderFile:2:undefined4 AddSourceFilter:3:undefined4 get_FilterCollection:2:undefined4 get_RegFilterCollection:2:undefined4 StopWhenReady:1:undefined4");
    addCom(m, "IMediaPosition", dispatch + " get_Duration:2:undefined4 put_CurrentPosition:3:undefined4 get_CurrentPosition:2:undefined4 get_StopTime:2:undefined4 put_StopTime:3:undefined4 get_PrerollTime:2:undefined4 put_PrerollTime:3:undefined4 put_Rate:3:undefined4 get_Rate:2:undefined4 CanSeekForward:2:undefined4 CanSeekBackward:2:undefined4");
    addCom(m, "IAMMultiMediaStream", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetInformation:3:undefined4 GetMediaStream:3:undefined4 EnumMediaStreams:3:undefined4 GetState:2:undefined4 SetState:2:undefined4 GetTime:2:undefined4 GetDuration:2:undefined4 Seek:3:undefined4 GetEndOfStreamEventHandle:2:undefined4 Initialize:4:undefined4 GetFilterGraph:2:undefined4 GetFilter:2:undefined4 AddMediaStream:5:undefined4 OpenFile:3:undefined4 OpenMoniker:4:undefined4 Render:2:undefined4");
    addCom(m, "IAudioMediaStream", mediaStream + " GetFormat:2:undefined4 SetFormat:2:undefined4 CreateSample:4:undefined4");
    addCom(m, "IDirectDrawMediaStream", mediaStream + " GetFormat:5:undefined4 SetFormat:3:undefined4 GetDirectDraw:2:undefined4 SetDirectDraw:2:undefined4 CreateSample:5:undefined4 GetTimePerFrame:2:undefined4");
    addCom(m, "IAudioData", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 SetBuffer:4:undefined4 GetInfo:4:undefined4 SetActual:2:undefined4 GetFormat:2:undefined4 SetFormat:2:undefined4");
    addCom(m, "ID3DXRenderToEnvMap", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 GetDesc:2:undefined4 BeginCube:2:undefined4 BeginSphere:2:undefined4 BeginHemisphere:3:undefined4 BeginParabolic:3:undefined4 Face:3:undefined4 End:2:undefined4 OnLostDevice:1:undefined4 OnResetDevice:1:undefined4");
    addCom(m, "ID3DXFont", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 GetDescA:2:undefined4 GetDescW:2:undefined4 GetTextMetricsA:2:undefined4 GetTextMetricsW:2:undefined4 GetDC:1:undefined4 GetGlyphData:5:undefined4 PreloadCharacters:3:undefined4 PreloadGlyphs:3:undefined4 PreloadTextA:3:undefined4 PreloadTextW:3:undefined4 DrawTextA:7:undefined4 DrawTextW:7:undefined4 OnLostDevice:1:undefined4 OnResetDevice:1:undefined4");
    addCom(m, "IDirect3DCubeTexture9", "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4 GetDevice:2:undefined4 SetPrivateData:5:undefined4 GetPrivateData:4:undefined4 FreePrivateData:2:undefined4 SetPriority:2:undefined4 GetPriority:1:undefined4 PreLoad:1:void GetType:1:undefined4 SetLOD:2:undefined4 GetLOD:1:undefined4 GetLevelCount:1:undefined4 SetAutoGenFilterType:2:undefined4 GetAutoGenFilterType:1:undefined4 GenerateMipSubLevels:1:void GetLevelDesc:3:undefined4 GetCubeMapSurface:4:undefined4 LockRect:6:undefined4 UnlockRect:3:undefined4 AddDirtyRect:3:undefined4");
    String unk = "QueryInterface:3:undefined4 AddRef:1:undefined4 Release:1:undefined4";
    addCom(m, "IDirectInputEffect", unk + " Initialize:4:undefined4 GetEffectGuid:2:undefined4 GetParameters:3:undefined4 SetParameters:3:undefined4 Start:3:undefined4 Stop:1:undefined4 GetEffectStatus:2:undefined4 Download:1:undefined4 Unload:1:undefined4 Escape:2:undefined4");
    addCom(m, "IKsPropertySet", unk + " Get:8:undefined4 Set:7:undefined4 QuerySupport:4:undefined4");
    addCom(m, "IDirectDrawSurface", unk + " AddAttachedSurface:2:undefined4 AddOverlayDirtyRect:2:undefined4 Blt:6:undefined4 BltBatch:4:undefined4 BltFast:6:undefined4 DeleteAttachedSurface:3:undefined4 EnumAttachedSurfaces:3:undefined4 EnumOverlayZOrders:4:undefined4 Flip:3:undefined4 GetAttachedSurface:3:undefined4 GetBltStatus:2:undefined4 GetCaps:2:undefined4 GetClipper:2:undefined4 GetColorKey:3:undefined4 GetDC:2:undefined4 GetFlipStatus:2:undefined4 GetOverlayPosition:3:undefined4 GetPalette:2:undefined4 GetPixelFormat:2:undefined4 GetSurfaceDesc:2:undefined4 Initialize:3:undefined4 IsLost:1:undefined4 Lock:5:undefined4 ReleaseDC:2:undefined4 Restore:1:undefined4 SetClipper:2:undefined4 SetColorKey:3:undefined4 SetOverlayPosition:3:undefined4 SetPalette:2:undefined4 Unlock:2:undefined4 UpdateOverlay:6:undefined4 UpdateOverlayDisplay:2:undefined4 UpdateOverlayZOrder:3:undefined4");
    addCom(m, "IDirectDrawStreamSample", unk + " GetMediaStream:2:undefined4 GetSampleTimes:4:undefined4 SetSampleTimes:3:undefined4 Update:5:undefined4 CompletionStatus:3:undefined4 GetSurface:3:undefined4 SetRect:2:undefined4");
    addCom(m, "IDxDiagProvider", unk + " Initialize:2:undefined4 GetRootContainer:2:undefined4");
    addCom(m, "IDxDiagContainer", unk + " GetNumberOfChildContainers:2:undefined4 EnumChildContainerNames:4:undefined4 GetChildContainer:3:undefined4 GetNumberOfProps:2:undefined4 EnumPropNames:4:undefined4 GetProp:3:undefined4");
    addCom(m, "IWbemLocator", unk + " ConnectServer:9:undefined4");
    addCom(m, "IWbemServices", unk + " OpenNamespace:6:undefined4 CancelAsyncCall:2:undefined4 QueryObjectSink:3:undefined4 GetObject:6:undefined4 GetObjectAsync:5:undefined4 PutClass:5:undefined4 PutClassAsync:5:undefined4 DeleteClass:5:undefined4 DeleteClassAsync:5:undefined4 CreateClassEnum:5:undefined4 CreateClassEnumAsync:5:undefined4 PutInstance:5:undefined4 PutInstanceAsync:5:undefined4 DeleteInstance:5:undefined4 DeleteInstanceAsync:5:undefined4 CreateInstanceEnum:5:undefined4 CreateInstanceEnumAsync:5:undefined4 ExecQuery:6:undefined4 ExecQueryAsync:6:undefined4 ExecNotificationQuery:6:undefined4 ExecNotificationQueryAsync:6:undefined4 ExecMethod:8:undefined4 ExecMethodAsync:7:undefined4");
    addCom(m, "IEnumWbemClassObject", unk + " Reset:1:undefined4 Next:5:undefined4 NextAsync:3:undefined4 Clone:2:undefined4 Skip:3:undefined4");
    addCom(m, "IWbemClassObject", unk + " GetQualifierSet:2:undefined4 Get:6:undefined4 Put:5:undefined4 Delete:2:undefined4 GetNames:5:undefined4 BeginEnumeration:2:undefined4 Next:6:undefined4 EndEnumeration:1:undefined4");
    addCom(m, "IBasicAudio", dispatch + " put_Volume:2:undefined4 get_Volume:2:undefined4 put_Balance:2:undefined4 get_Balance:2:undefined4");
    addCom(m, "IBaseFilter", unk + " GetClassID:2:undefined4 Stop:1:undefined4 Pause:1:undefined4 Run:3:undefined4 GetState:3:undefined4 SetSyncSource:2:undefined4 GetSyncSource:2:undefined4 EnumPins:2:undefined4 FindPin:3:undefined4 QueryFilterInfo:2:undefined4 JoinFilterGraph:3:undefined4 QueryVendorInfo:2:undefined4");
    addCom(m, "IDMOWrapperFilter", unk + " Init:3:undefined4");
    m.put("IDirectInputDevice8", m.get("IDirectInputDevice8A"));
    m.put("IDirectInput8", m.get("IDirectInput8A"));
    return Collections.unmodifiableMap(m);
  }
  static final Map<String, List<ComMethod>> COM_METHODS = comFallbacks();

  String knownInterface(String name) {
    if (name == null) return null;
    String n = name.toLowerCase(Locale.ROOT).replaceFirst("^struct ", "").replaceFirst("(_?vtbl|_?vtable)$", "");
    for (String k : COM_METHODS.keySet())
      if (n.equals(k.toLowerCase(Locale.ROOT)) || n.equals("lp" + k.substring(1).toLowerCase(Locale.ROOT))) return k;
    // a class of the program's own with a vtable type rt vtbltype made (<Class>Vtbl, slots typed from the functions)
    String bare = name.replaceFirst("^struct ", "");
    if (!bare.toLowerCase(Locale.ROOT).matches(".*(vtbl|vtable)$")) {
      List<DataType> found = new ArrayList<>();
      currentProgram.getDataTypeManager().findDataTypes(bare + "Vtbl", found);
      for (DataType d : found) if (d.getCategoryPath().getPath().equals("/rt_vtbl") && d instanceof Composite) return bare;
    }
    return null;
  }
  DataType stripType(DataType t) {
    Set<DataType> seen = new HashSet<>();
    while (t instanceof TypeDef td && seen.add(t)) t = td.getBaseDataType();
    return t;
  }
  String interfaceOf(DataType t) {
    Set<DataType> seen = new HashSet<>();
    while (t != null && seen.add(t)) {
      if (t.getName().toLowerCase(Locale.ROOT).matches(".*(vtbl|vtable)$")) return null;
      String n = knownInterface(t.getName()); if (n != null) return n;
      if (t instanceof TypeDef td) t = td.getBaseDataType();
      else if (t instanceof Pointer p) t = p.getDataType();
      else break;
    }
    return null;
  }
  DataType readonlyType(String name) throws Exception {
    List<DataType> found = new ArrayList<>();
    currentProgram.getDataTypeManager().findDataTypes(name, found);
    if (found.isEmpty()) for (DataTypeManager ar : archives()) { ar.findDataTypes(name, found); if (!found.isEmpty()) break; }
    return found.isEmpty() ? null : found.get(0);
  }
  DataTypeComponent exactComponent(Composite c, int offset) {
    DataTypeComponent found = null;
    for (DataTypeComponent field : c.getDefinedComponents()) if (field.getOffset() == offset) {
      if (found != null) return null; // an ambiguous union is not an interface/field proof
      found = field;
    }
    return found;
  }
  ComMethod comMethod(String iface, long offset) throws Exception {
    if (offset < 0 || offset % 4 != 0 || offset > 4096) return null;
    List<ComMethod> ms = COM_METHODS.get(iface);
    ComMethod fallback = ms != null && offset / 4 < ms.size() ? ms.get((int) (offset / 4)) : null;
    for (String candidate : List.of(iface + "Vtbl", iface + "_Vtbl", iface)) {
      DataType t = stripType(readonlyType(candidate));
      if (t instanceof Pointer p) t = stripType(p.getDataType());
      if (!(t instanceof Composite c)) continue;
      if (candidate.equals(iface)) {
        DataTypeComponent first = exactComponent(c, 0);
        DataType vt = first == null ? null : stripType(first.getDataType());
        if (!(vt instanceof Pointer p) || !(stripType(p.getDataType()) instanceof Composite)) continue;
        c = (Composite) stripType(p.getDataType());
      }
      DataTypeComponent field = exactComponent(c, (int) offset);
      if (field == null || field.getOffset() != offset) continue;
      DataType ft = stripType(field.getDataType());
      if (ft instanceof Pointer p) ft = stripType(p.getDataType());
      if (ft instanceof FunctionDefinition fd && !fd.hasVarArgs() && fd.getArguments().length > 0) {
        String cc = baseConv(fd.getCallingConventionName());
        ComMethod typed = new ComMethod(field.getFieldName() == null ? fd.getName() : field.getFieldName(), fd.getArguments().length,
            fd.getReturnType().getDisplayName(), "Ghidra type: " + c.getPathName(), fd);
        // Ghidra's C parser may drop __stdcall on function pointers. A known SDK interface supplies the convention,
        // but only when the field's explicit stack size agrees with that method's ABI.
        if ("__stdcall".equals(cc) || (fallback != null && typed.words == fallback.words &&
            (cc == null || cc.equals("unknown") || cc.equals("default")))) return typed;
        // a vtable rt vtbltype built: every slot carries its function's own convention
        if (fallback == null && c.getCategoryPath().getPath().equals("/rt_vtbl") && cc != null
            && (cc.equals("__thiscall") || cc.equals("__cdecl") || cc.equals("__fastcall"))) {
          typed.convention = cc;
          return typed;
        }
      }
    }
    return fallback;
  }

  static class CallValue {
    final String id, origin; final DataType type; final CallValue base; final long offset;
    CallValue(String id, String origin, DataType t, CallValue b, long off) { this.id=id; this.origin=origin; type=t; base=b; offset=off; }
  }
  static final Pattern SIMPLE_MEMORY = Pattern.compile(".*\\[(0x[0-9a-fA-F]+|[A-Z][A-Z0-9]*)(?: ([+-]) (0x[0-9a-fA-F]+))?\\]");
  boolean writesRegister(Instruction i, String reg) {
    for (Object o : i.getResultObjects())
      if (o instanceof Register r && r.getBaseRegister().getName().equals(reg)) return true;
    return false;
  }
  boolean branchEntry(Instruction i, Function f) {
    if (i.getAddress().equals(f.getEntryPoint())) return false;
    for (Reference r : currentProgram.getReferenceManager().getReferencesTo(i.getAddress()))
      if (r.getReferenceType().isJump()) return true;
    return false;
  }
  CallValue registerValue(String reg, Instruction before, Function f, int depth) {
    if (depth > 12) return new CallValue("depth:" + reg + ":" + (before == null ? "entry" : h(before.getAddress())), "unknown (trace limit)", null, null, 0);
    Register r = currentProgram.getRegister(reg);
    String base = r == null ? reg : r.getBaseRegister().getName();
    for (Instruction i = before; i != null && f.getBody().contains(i.getAddress()); i = i.getPrevious()) {
      if (i.getFlowType().isCall() || i.getFlowType().isJump() || i.getFlowType().isTerminal())
        return new CallValue(base + "@boundary:" + h(i.getAddress()), base + " (not traced across control flow)", null, null, 0);
      if (writesRegister(i, base)) {
        if (i.getMnemonicString().equals("MOV") && i.getNumOperands() == 2 && i.getDefaultOperandRepresentation(0).equals(reg))
          return operandValue(i, 1, f, depth + 1);
        return new CallValue(base + "@write:" + h(i.getAddress()), base + " written at " + h(i.getAddress()), null, null, 0);
      }
      if (branchEntry(i, f)) return new CallValue(base + "@join:" + h(i.getAddress()), base + " (incoming values not proved)", null, null, 0);
    }
    for (Parameter p : f.getParameters())
      if (p.isRegisterVariable() && p.getRegister().getBaseRegister().getName().equals(base))
        return new CallValue(base + "@entry", p.getName(), p.getDataType(), null, 0);
    return new CallValue(base + "@entry", base + " at function entry", null, null, 0);
  }
  CallValue operandValue(Instruction i, int op, Function f, int depth) {
    String text = i.getDefaultOperandRepresentation(op);
    if (currentProgram.getRegister(text) != null) return registerValue(text, i.getPrevious(), f, depth);
    java.util.regex.Matcher m = SIMPLE_MEMORY.matcher(text);
    if (!m.matches()) return new CallValue("operand:" + h(i.getAddress()) + ":" + op, text, null, null, 0);
    long off = m.group(3) == null ? 0 : Long.parseLong(m.group(3).substring(2), 16) * ("-".equals(m.group(2)) ? -1 : 1);
    CallValue base = null;
    DataType type = null;
    String origin;
    if (m.group(1).startsWith("0x")) {
      Address a = toAddr(Long.parseLong(m.group(1).substring(2), 16) + off);
      Data d = currentProgram.getListing().getDataAt(a);
      type = d == null ? null : d.getDataType();
      origin = nameAt(a) == null ? h(a) : nameAt(a) + " (" + h(a) + ")";
    }
    else {
      base = registerValue(m.group(1), i.getPrevious(), f, depth + 1);
      DataType t = stripType(base.type);
      if (t instanceof Pointer p) t = stripType(p.getDataType());
      String fieldName = null;
      if (t instanceof Composite c && off >= 0 && off <= Integer.MAX_VALUE) {
        DataTypeComponent field = exactComponent(c, (int) off);
        if (field != null && field.getOffset() == off) { type = field.getDataType(); fieldName = field.getFieldName(); }
      }
      origin = base.origin + (fieldName == null ? "->" + String.format("[+0x%x]", off) : "->" + fieldName + String.format(" (+0x%x)", off));
    }
    // Include the load site: two loads of mutable memory are not assumed to hold the same pointer.
    return new CallValue("load@" + h(i.getAddress()) + ":" + op, origin, type, base, off);
  }
  CallValue callTarget(Instruction call, Function f) { return operandValue(call, 0, f, 0); }

  // the decompiler's data flow for a CALLIND: it follows the object across branches and joins where the instruction
  // walk above stops (a register loaded before a branch). Per icalls request, one decompilation per function
  final Map<Address, HighFunction> icallHigh = new HashMap<>();
  HighFunction highOf(Function f) {
    if (icallHigh.containsKey(f.getEntryPoint())) return icallHigh.get(f.getEntryPoint());
    DecompileResults res = decompHigh().decompileFunction(f, 60, TaskMonitor.DUMMY);
    HighFunction hf = res.decompileCompleted() ? res.getHighFunction() : null;
    icallHigh.put(f.getEntryPoint(), hf);
    return hf;
  }
  static Varnode plain(Varnode v) { return plain(v, 0); }
  static Varnode plain(Varnode v, int depth) {
    if (depth > 6) return v;  // a loop's MULTIEQUAL reaches itself
    for (int k = 0; v != null && k < 32; k++) {
      PcodeOp d = v.getDef();
      if (d == null) return v;
      int c = d.getOpcode();
      // not INDIRECT: its input is the value before a call that may change it (CreateDevice writing the device)
      if (c == PcodeOp.COPY || c == PcodeOp.CAST) v = d.getInput(0);
      else if (c == PcodeOp.MULTIEQUAL) {  // every path the same value: that value
        Varnode one = plain(d.getInput(0), depth + 1);
        for (int i = 1; i < d.getNumInputs() && one != null; i++) {
          Varnode o = plain(d.getInput(i), depth + 1);
          if (o == null || !(o == one || (o.isConstant() && one.isConstant() && o.getOffset() == one.getOffset()))) one = null;
        }
        return one == null ? v : one;
      }
      else return v;
    }
    return v;
  }
  /** a pointer as base + constant offset */
  static Object[] baseOff(Varnode p) {
    p = plain(p);
    PcodeOp d = p == null ? null : p.getDef();
    if (d != null && (d.getOpcode() == PcodeOp.INT_ADD || d.getOpcode() == PcodeOp.PTRSUB) && d.getInput(1).isConstant())
      return new Object[] {d.getInput(0), d.getInput(1).getOffset()};
    if (d != null && d.getOpcode() == PcodeOp.PTRADD && d.getInput(1).isConstant() && d.getInput(2).isConstant())
      return new Object[] {d.getInput(0), d.getInput(1).getOffset() * d.getInput(2).getOffset()};
    return new Object[] {p, 0L};
  }
  /** where a value comes from: a global, a field of a traced value, a parameter - with the type that place has */
  CallValue highValue(Varnode v, int depth) {
    v = plain(v);
    if (v == null || depth > 8) return null;
    if (v.isConstant()) return new CallValue("const:" + v.getOffset(), String.format("0x%x", v.getOffset()), null, null, 0);
    PcodeOp d = v.getDef();
    if (d != null && d.getOpcode() == PcodeOp.LOAD) {
      Object[] bo = baseOff(d.getInput(1));
      Varnode b = plain((Varnode) bo[0]);
      long off = (Long) bo[1];
      // a global: the constant address (PTRSUB(0, addr) or a constant pointer) plus the offset
      Long ga = null;
      if (b != null && b.isConstant()) ga = b.getOffset() + off;
      else if (b != null && b.getDef() != null && b.getDef().getOpcode() == PcodeOp.PTRSUB && b.getDef().getInput(0).isConstant()
               && b.getDef().getInput(0).getOffset() == 0 && b.getDef().getInput(1).isConstant()) ga = b.getDef().getInput(1).getOffset() + off;
      if (ga != null) {
        Address a = toAddr(ga);
        Data dd = currentProgram.getListing().getDataAt(a);
        String nm = nameAt(a);
        return new CallValue("global:" + h(a), (nm == null ? h(a) : nm + " (" + h(a) + ")"), dd == null ? null : dd.getDataType(), null, 0);
      }
      // an element of a global table: the constant base plus a register index (PTRADD, or INT_ADD of a scaled index)
      PcodeOp bd = b == null ? null : b.getDef();
      if (bd != null && (bd.getOpcode() == PcodeOp.PTRADD || bd.getOpcode() == PcodeOp.INT_ADD)) {
        Long tb = null;
        for (int k = 0; k < 2 && tb == null; k++) {
          Varnode in = plain(bd.getInput(k));
          if (in == null) continue;
          if (in.isConstant() && in.getOffset() > 0x10000) tb = in.getOffset();
          else if (in.getDef() != null && in.getDef().getOpcode() == PcodeOp.PTRSUB && in.getDef().getInput(0).isConstant()
                   && in.getDef().getInput(0).getOffset() == 0 && in.getDef().getInput(1).isConstant()) tb = in.getDef().getInput(1).getOffset();        }
        if (tb != null) {
          Address ta = toAddr(tb + off);
          Data dd = currentProgram.getListing().getDataContaining(ta);
          String nm = nameAt(dd != null ? dd.getAddress() : ta);
          DataType et = null;
          if (dd != null && stripType(dd.getDataType()) instanceof Array arr) {
            et = arr.getDataType();
            // an array of records: the field the base points at (g_ChannelSlots+8 -> each slot's p3DBuffer)
            if (stripType(et) instanceof Composite rec && rec.getLength() > 0) {
              DataTypeComponent fc = exactComponent(rec, (int) (ta.subtract(dd.getAddress()) % rec.getLength()));
              et = fc == null ? null : fc.getDataType();
            }
          }
          return new CallValue("table:" + h(dd != null ? dd.getAddress() : ta), (nm == null ? h(ta) : nm + " (" + h(ta) + ")") + "[i]", et, null, 0);
        }
      }
      CallValue base = highValue(b, depth + 1);
      if (base == null) return null;
      DataType t = stripType(base.type), ft = null;
      String fieldName = null;
      if (t instanceof Pointer p) t = stripType(p.getDataType());
      if (t instanceof Composite c && off >= 0 && off <= Integer.MAX_VALUE) {
        DataTypeComponent field = exactComponent(c, (int) off);
        if (field != null && field.getOffset() == off) { ft = field.getDataType(); fieldName = field.getFieldName(); }
      }
      else if (t instanceof Pointer && off == 0) ft = t;  // through a pointer to a pointer (IDirect3DDevice9 **)
      return new CallValue(base.id + "->" + off, base.origin + (fieldName == null ? String.format("->[+0x%x]", off)
          : "->" + fieldName + String.format(" (+0x%x)", off)), ft, base, off);
    }
    HighVariable hv = v.getHigh();
    DataType ht = hv == null ? null : hv.getDataType();
    // a global read in place: the decompiler's varnode is the memory itself
    if (v.getAddress().isMemoryAddress() && !v.getAddress().isStackAddress()) {
      Address a = v.getAddress();
      Data dd = currentProgram.getListing().getDataAt(a);
      String nm = nameAt(a);
      return new CallValue("global:" + h(a), (nm == null ? h(a) : nm + " (" + h(a) + ")"), dd == null ? ht : dd.getDataType(), null, 0);
    }
    if (hv instanceof HighParam hp) return new CallValue("param:" + hp.getSlot(), hp.getName(), ht, null, 0);
    if (v.isInput()) return new CallValue("input:" + v.getAddress(), "input " + v.getAddress(), ht, null, 0);
    if (d != null && (d.getOpcode() == PcodeOp.CALL || d.getOpcode() == PcodeOp.CALLIND))
      return new CallValue("call:" + d.getSeqnum(), "result of the call at " + h(d.getSeqnum().getTarget()), ht, null, 0);
    return new CallValue("vn:" + d, "value of " + (d == null ? v.toString() : d.getMnemonic() + " at " + h(d.getSeqnum().getTarget())), ht, null, 0);
  }
  /** {object, vtable offset, this matches} of a CALLIND that has the COM shape: *(*(obj) + off)(obj, ...) */
  Object[] highCom(Instruction call, Function f) {
    HighFunction hf = highOf(f);
    if (hf == null) return null;
    for (Iterator<PcodeOpAST> it = hf.getPcodeOps(call.getAddress()); it.hasNext(); ) {
      PcodeOpAST op = it.next();
      if (op.getOpcode() != PcodeOp.CALLIND) continue;
      Varnode t = plain(op.getInput(0));
      if (t == null || t.getDef() == null || t.getDef().getOpcode() != PcodeOp.LOAD) return null;
      Object[] slot = baseOff(t.getDef().getInput(1));
      Varnode vt = plain((Varnode) slot[0]);
      if (vt == null || vt.getDef() == null || vt.getDef().getOpcode() != PcodeOp.LOAD) return null;
      Object[] objp = baseOff(vt.getDef().getInput(1));
      if ((Long) objp[1] != 0) return null;
      Varnode obj = plain((Varnode) objp[0]);
      CallValue ov = highValue(obj, 0);
      if (ov == null) return null;
      // the object's own type as the decompiler propagated it (a local holding the device) when its place has none
      if (ov.type == null && obj.getHigh() != null) ov = new CallValue(ov.id, ov.origin, obj.getHigh().getDataType(), ov.base, ov.offset);
      boolean same = false;
      String selfOrigin = null;
      if (op.getNumInputs() > 1) {
        Varnode self = plain(op.getInput(1));
        CallValue sv = highValue(self, 0);
        selfOrigin = sv == null ? String.valueOf(self) : sv.origin + " [" + sv.id + "]";
        same = self == obj || (sv != null && sv.id.equals(ov.id) && sv.id.startsWith("global:") || sv != null && sv.id.equals(ov.id) && sv.id.contains("->"));
      }
      return new Object[] {ov, slot[1], same, selfOrigin + " vs [" + ov.id + "]"};
    }
    return null;
  }
  Map<Address, String> methodClass;  // a function's class by the rt vtbltype vtables it sits in (base first)
  String classOfMethod(Function f) {
    if (methodClass == null) {
      methodClass = new HashMap<>();
      Category c = currentProgram.getDataTypeManager().getCategory(new CategoryPath("/rt_vtbl"));
      List<Structure> vts = new ArrayList<>();
      if (c != null) for (DataType d : c.getDataTypes()) if (d instanceof Structure s && s.getName().endsWith("Vtbl")) vts.add(s);
      // the vtable with fewer distinct functions is the more basic class: a shared method goes to it
      vts.sort(Comparator.comparingInt(Structure::getNumComponents));
      for (Structure s : vts)
        for (DataTypeComponent m : s.getDefinedComponents()) {
          String cm = m.getComment();
          if (cm == null || !cm.startsWith("0x")) continue;
          try { methodClass.putIfAbsent(toAddr(Long.parseLong(cm.split(" ")[0].substring(2), 16)), s.getName().replaceFirst("Vtbl$", "")); }
          catch (NumberFormatException ignored) { }
        }
    }
    return f == null ? null : methodClass.get(f.getEntryPoint());
  }

  /** no instruction of f before the call writes ECX and no call in between clobbers it: ECX still holds what it held
   *  at the entry (conservative: any write anywhere earlier in the body counts) */
  boolean ecxUntouched(Function f, Instruction call) {
    for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
      if (i.getAddress().compareTo(call.getAddress()) >= 0) break;
      if (i.getFlowType().isCall() || writesRegister(i, "ECX")) return false;
    }
    return true;
  }

  static boolean untraced(String origin) {
    return origin == null || origin.contains("not traced") || origin.contains("not proved") || origin.contains("trace limit")
        || origin.contains(" written at ") || origin.contains("at function entry");
  }

  JsonObject comEvidence(Instruction call, String requested) throws Exception {
    Function f = currentProgram.getFunctionManager().getFunctionContaining(call.getAddress());
    CallValue target = callTarget(call, f);
    JsonObject o = new JsonObject();
    o.addProperty("target_origin", target.origin);
    o.addProperty("com_shape", false);
    boolean shape = target.base != null && target.base.base != null && target.base.offset == 0;
    CallValue object = shape ? target.base.base : null;
    CallValue regObject = object;  // the walk's own object: what its PUSH check compares against
    long slotOff = shape ? target.offset : 0;
    Boolean highSame = null;
    if (!shape || untraced(object.origin) || object.type == null) {
      Object[] hc = highCom(call, f);
      if (hc != null && (!shape || !untraced(((CallValue) hc[0]).origin))) {
        object = (CallValue) hc[0]; slotOff = (Long) hc[1]; highSame = (Boolean) hc[2]; shape = true;
        o.addProperty("traced_by", "decompiler data flow");
        if (!highSame) o.addProperty("this_origin", (String) hc[3]);
      }
    }
    if (!shape) {
      // a function pointer: where the decompiler's data flow says the target comes from (GetProcAddress's result,
      // a field, a table, a parameter) and the type that place has
      HighFunction hf = highOf(f);
      if (hf != null)
        for (Iterator<PcodeOpAST> it = hf.getPcodeOps(call.getAddress()); it.hasNext(); ) {
          PcodeOpAST op = it.next();
          if (op.getOpcode() != PcodeOp.CALLIND) continue;
          CallValue tv = highValue(op.getInput(0), 0);
          if (tv != null) {
            o.addProperty("pointer_origin", tv.origin);
            if (tv.type != null) o.addProperty("pointer_type", tv.type.getDisplayName());
            if (tv.base != null && tv.base.type != null) o.addProperty("pointer_field_of_type", tv.base.type.getDisplayName());
            PcodeOp d = plain(op.getInput(0)) == null ? null : plain(op.getInput(0)).getDef();
            if (d != null && d.getOpcode() == PcodeOp.CALL) {
              Function g = currentProgram.getFunctionManager().getFunctionAt(d.getInput(0).getAddress());
              if (g != null) o.addProperty("pointer_from_call", g.getName(true));
            }
          }
          break;
        }
      return o;
    }
    o.addProperty("com_shape", true);
    o.addProperty("object_origin", object.origin);
    o.addProperty("vtable_offset", slotOff); o.addProperty("vtable_offset_hex", String.format("0x%x", slotOff));
    if (object.type != null) o.addProperty("object_type", object.type.getDisplayName());
    // the place the object was read from: a field of what type (typing that field is what proves the interface)
    if (object.base != null) {
      o.addProperty("field_of", object.base.origin);
      o.addProperty("field_offset", String.format("0x%x", object.offset));
      if (object.base.type != null) o.addProperty("field_of_type", object.base.type.getDisplayName());
    }
    final long off = slotOff;
    target = new CallValue(target.id, target.origin, target.type, target.base, off);
    boolean same = highSame != null && highSame;
    if (!same && regObject != null) {
      Instruction push = call.getPrevious();
      int n = 0;
      for (; push != null && f.getBody().contains(push.getAddress()) && n++ < 32; push = push.getPrevious()) {
        if (push.getMnemonicString().equals("PUSH")) break;
        if (push.getFlowType().isCall() || push.getFlowType().isJump() || writesSp(push)
            || (push.getNumOperands() > 0 && push.getDefaultOperandRepresentation(0).contains("[ESP"))) { push = null; break; }
      }
      same = push != null && n <= 32 && regObject.id.equals(operandValue(push, 0, f, 0).id);
      if (same && highSame != null) o.addProperty("this_by", "instruction walk");
      if (!same && highSame == null) {  // the walk back from the PUSH crossed a join the object's own load did not: the data flow decides
        Object[] hc = highCom(call, f);
        if (hc != null && (Boolean) hc[2] && (Long) hc[1] == off) {
          same = true;
          if (((CallValue) hc[0]).type != null) object = (CallValue) hc[0];
          o.addProperty("this_by", "decompiler data flow");
        }
      }
    }
    o.addProperty("this_matches", same);
    String typed = interfaceOf(object.type);
    // a type that is only the decompiler's own inference for a local or a merged value (not a global's, a field's,
    // a parameter's): a guess - a cube texture in a local it typed as a plain texture, an effect as the device
    if (typed != null && (object.id.startsWith("vn:") || object.id.startsWith("call:") || object.id.startsWith("input:")))
      o.addProperty("type_is_guess", true);
    // this of a method that sits in a class's vtable (rt vtbltype): an object of that class, whatever type the
    // auto-parameter has (a __thiscall in a plain namespace gets void *)
    if (typed == null && (object.origin.equals("this") || object.origin.startsWith("ECX at function entry"))) {
      String cls = classOfMethod(f);
      if (cls != null) { typed = cls; o.addProperty("this_class_by", "vtable slot of " + cls); }
    }
    String iface = requested == null ? typed : knownInterface(requested);
    if (requested != null && iface == null) iface = requested;
    if (iface != null) o.addProperty("interface", iface);
    if (typed != null) o.addProperty("typed_interface", typed);
    // QueryInterface/AddRef/Release are the first three slots of every COM interface: a typed one is no conflict
    if (typed != null && "IUnknown".equals(iface) && target.offset >= 0 && target.offset <= 8) iface = typed;
    if (typed != null && requested != null && !typed.equals(iface)) { o.addProperty("interface_conflict", true); return o; }
    if (iface == null) return o;
    ComMethod method = comMethod(iface, target.offset);
    // __thiscall: the object goes in ECX, not on the stack
    if (method != null && "__thiscall".equals(method.convention)) {
      CallValue ecx = registerValue("ECX", call.getPrevious(), f, 0);
      same = (regObject != null && ecx.id.equals(regObject.id)) || ecx.id.equals(object.id)
          // ECX untouched since the entry of a __thiscall method, the object its own this: the same value
          || ((ecx.id.equals("ECX@entry") || ecxUntouched(f, call)) && object.origin.equals("this")
              && "__thiscall".equals(baseConv(f.getCallingConventionName())));
      o.addProperty("this_matches", same);
      o.addProperty("this_by", "ECX");
    }
    if (!same || method == null) return o;
    o.addProperty("method", method.name); o.addProperty("argc", method.argc); o.addProperty("argument_words", method.words); o.addProperty("method_source", method.source);
    String proto;
    o.addProperty("convention", method.convention);
    if (method.signature != null) proto = callPrototype(method.signature, method.convention);
    else {
      StringJoiner args = new StringJoiner(", "); args.add("void *self");
      for (int a = 1; a < method.argc; a++) args.add("undefined4 arg" + a);
      proto = method.returnType + " __stdcall callsite(" + args + ")";
    }
    o.addProperty("prototype", proto);
    return o;
  }

  boolean writesSp(Instruction i) {
    for (Object obj : i.getResultObjects())
      if (obj instanceof Register r && r.getBaseRegister().getName().equals("ESP")) return true;
    return false;
  }

  boolean epilogueAfter(Instruction i, Function f) {
    for (int n = 0; i != null && n < 6 && f.getBody().contains(i.getAddress()); n++, i = i.getNext()) {
      if (i.getFlowType().isTerminal()) return true;
      String m = i.getMnemonicString();
      if (!m.equals("POP") && !m.equals("LEAVE") && !m.equals("NOP")) return false;
    }
    return false;
  }

  static class StackPaths {
    final Set<Integer> counts = new TreeSet<>(); final Set<String> problems = new LinkedHashSet<>();
    final List<String> evidence = new ArrayList<>(); int paths, visited;
    final Set<Instruction> boundaryCalls = new LinkedHashSet<>();  // earlier CALLs a path stopped at
    // room for locals (SUB ESP, PUSH ECX) the walk back from an earlier call stopped at with bytes of it unmatched:
    // the same pattern passes arguments, so it holds only when the function frees the room itself (balanced)
    final Set<String> room = new LinkedHashSet<>();
  }
  Set<Address> entrySaves(Function f) {
    Set<Address> prologue = new HashSet<>();
    for (Instruction p = currentProgram.getListing().getInstructionAt(f.getEntryPoint()); p != null && prologue.size() < 12; p = p.getNext()) {
      String t = p.toString();
      if (!(t.matches("PUSH (EBP|EBX|ESI|EDI)") || t.equals("MOV EBP,ESP") || t.equals("MOV EDI,EDI") || t.matches("SUB ESP,0x[0-9a-f]+"))) break;
      prologue.add(p.getAddress());
    }
    return prologue;
  }
  List<Instruction> preceding(Instruction at, Function f) {
    Map<Address, Instruction> ps = new LinkedHashMap<>();
    Listing l = currentProgram.getListing();
    Instruction prev = at.getPrevious();
    if (prev != null && f.getBody().contains(prev.getAddress()) && at.getAddress().equals(prev.getFallThrough())) ps.put(prev.getAddress(), prev);
    for (Reference r : currentProgram.getReferenceManager().getReferencesTo(at.getAddress()))
      if (r.getReferenceType().isJump() && f.getBody().contains(r.getFromAddress())) {
        Instruction p = l.getInstructionAt(r.getFromAddress()); if (p != null) ps.put(p.getAddress(), p);
      }
    return new ArrayList<>(ps.values());
  }
  void countPath(Instruction i, Function f, Set<Address> prologue, Set<String> popped, int bytes,
                 Set<Address> active, StackPaths out) throws Exception {
    if (out.visited++ > 1024 || out.paths >= 64 || active.size() >= 128) { out.problems.add("stack path exploration limit reached"); return; }
    if (!active.add(i.getAddress())) { out.problems.add("loop in incoming stack setup"); return; }
    try {
      if (i.getFlowType().isCall() && !prologue.contains(i.getAddress())) out.boundaryCalls.add(i);
      if (prologue.contains(i.getAddress()) || i.getFlowType().isCall()) { out.counts.add(bytes); out.paths++; return; }
      String m = i.getMnemonicString();
      if (m.equals("PUSH")) {
        if ((i.getByte(0) & 0xff) == 0x66) out.problems.add("16-bit PUSH needs an explicit prototype");
        bytes += 4;
        String e = h(i.getAddress()) + " " + i;
        if (out.evidence.size() < 24 && !out.evidence.contains(e)) out.evidence.add(e);
        if (popped.contains(i.getDefaultOperandRepresentation(0))) out.problems.add("PUSH may save a register rather than pass an argument: " + i);
      }
      else if (writesSp(i)) { out.problems.add("stack adjustment/reserved argument area before call: " + i); return; }
      if (i.getAddress().equals(f.getEntryPoint())) { out.counts.add(bytes); out.paths++; return; }
      List<Instruction> ps = preceding(i, f);
      if (ps.isEmpty()) { out.problems.add("incoming stack setup is incomplete"); return; }
      for (Instruction p : ps) countPath(p, f, prologue, popped, bytes, active, out);
    }
    finally { active.remove(i.getAddress()); }
  }
  StackPaths stackPaths(Instruction call, Function f) throws Exception {
    StackPaths paths = new StackPaths(); Set<String> popped = new HashSet<>();
    for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true))
      if (i.getMnemonicString().equals("POP") && i.getNumOperands() == 1) popped.add(i.getDefaultOperandRepresentation(0));
    List<Instruction> ps = preceding(call, f);
    if (ps.isEmpty() && call.getAddress().equals(f.getEntryPoint())) { paths.counts.add(0); paths.paths=1; }
    else if (ps.isEmpty()) paths.problems.add("incoming stack setup is incomplete");
    Set<Address> prologue = entrySaves(f);
    for (Instruction p : ps) countPath(p, f, prologue, popped, 0, new HashSet<>(), paths);
    if (paths.counts.size() > 1) paths.problems.add("incoming paths disagree on stack bytes: " + paths.counts);
    // an earlier CALL bounds the arguments only when nothing that may be one stays on the stack across it: walking
    // back from it, its own arguments (its purge) and what POP / ADD ESP / other calls take off are matched with
    // PUSHes; a PUSH left over must be a register save (the function POPs that register) or the room MSVC makes for a
    // local with PUSH ECX right after the prologue; the frame set up at the entry (SEH, SUB ESP) ends the walk -
    // anything else may be an argument of this call
    Set<Address> frame = paths.boundaryCalls.isEmpty() ? prologue : frameSetup(f, prologue);
    for (Instruction c : paths.boundaryCalls) {
      Set<String> left = new LinkedHashSet<>();
      int purge = callPurge(c);
      if (purge < 0) left.add("the purge of the earlier call at " + h(c.getAddress()) + " is not known");
      else {
        int[] visits = {0};
        surviving(c, f, frame, popped, purge, new HashSet<>(), new HashSet<>(), visits, left, paths.room);
      }
      for (String s : left) paths.problems.add(s + ": what was pushed before it may be arguments of this call");
    }
    return paths;
  }

  /** the bytes of its own stack arguments a CALL removes (callee-cleans): a direct callee's RET (a thunk's: its
   *  target's signature), an indirect call's override; -1 when not known */
  int callPurge(Instruction call) throws Exception {
    Address[] flows = call.getFlows();
    if (flows.length == 1) {
      Function g = currentProgram.getFunctionManager().getFunctionAt(flows[0]);
      if (g == null) return -1;
      int p = knownPurge(g);
      if (p != Function.UNKNOWN_STACK_DEPTH_CHANGE && p != Function.INVALID_STACK_DEPTH_CHANGE && p >= 0) return p;
      if (g.isThunk() && g.getThunkedFunction(true) != null) return signaturePurge(g.getThunkedFunction(true).getSignature());
      return -1;
    }
    Function f = currentProgram.getFunctionManager().getFunctionContaining(call.getAddress());
    List<Symbol> syms = callOverrides(f, call.getAddress());
    if (syms.size() != 1) return -1;
    DataTypeSymbol ds = HighFunctionDBUtil.readOverride(syms.get(0));
    return ds != null && ds.getDataType() instanceof FunctionSignature sig ? signaturePurge(sig) : -1;
  }

  /** what a callee of this signature removes: its stack words for __stdcall / __thiscall (this in ECX), 0 for
   *  __cdecl (the caller's ADD ESP); -1 for another convention or varargs */
  int signaturePurge(FunctionSignature sig) {
    String cc = baseConv(sig.getCallingConventionName());
    if ("__cdecl".equals(cc)) return 0;
    if (sig.hasVarArgs() || !("__stdcall".equals(cc) || "__thiscall".equals(cc))) return -1;
    int bytes = 0;
    ParameterDefinition[] args = sig.getArguments();
    for (int k = "__thiscall".equals(cc) ? 1 : 0; k < args.length; k++)
      bytes += Math.max(1, (args[k].getDataType().getLength() + 3) / 4) * 4;
    return bytes;
  }

  /** walks back from the instruction before `at` to the prologue or the entry with `debt` bytes still to be matched
   *  with earlier PUSHes (what later instructions took off the stack); a PUSH beyond them that is no save goes to
   *  `left` */
  void surviving(Instruction at, Function f, Set<Address> prologue, Set<String> popped, int debt, Set<Address> active, Set<String> done,
                 int[] visits, Set<String> left, Set<String> rooms) throws Exception {
    List<Instruction> ps = preceding(at, f);
    if (ps.isEmpty()) {
      if (!at.getAddress().equals(f.getEntryPoint())) left.add("incoming stack before the earlier call is incomplete");
      return;
    }
    for (Instruction i : ps) {
      if (!done.add(h(i.getAddress()) + ":" + debt)) continue;  // walked from here with this debt already
      if (visits[0]++ > 4096 || active.size() >= 512) { left.add("stack path exploration limit reached before the earlier call"); return; }
      if (!active.add(i.getAddress())) continue;  // a loop: its stack is balanced or the walk from its entry says so
      try {
        int d = debt;
        String m = i.getMnemonicString(), t = i.toString();
        if (prologue.contains(i.getAddress())) {
          // the frame's room for locals with bytes of it not taken by the earlier calls may hold arguments of this
          // call as well (SUB ESP,4; MOV [ESP],x; CALL helper): proved later by the function freeing it
          int n = t.matches("SUB ESP,0x[0-9a-f]+") ? Integer.decode(t.substring(8)) : t.equals("PUSH ECX") ? 4
              : t.startsWith("AND ESP,") || allocaProbe(i) ? Integer.MAX_VALUE : 0;
          if (d < n) rooms.add(t + " at " + h(i.getAddress()));
          continue;
        }
        if (i.getFlowType().isCall()) {
          int p = callPurge(i);
          if (p < 0) { left.add("the purge of the call at " + h(i.getAddress()) + " is not known"); continue; }
          d += p;
        }
        else if (m.equals("PUSH")) {
          if (d >= 4) d -= 4;
          else {
            String op = i.getDefaultOperandRepresentation(0);
            boolean save = popped.contains(op);
            boolean room = op.equals("ECX") && afterPrologue(i, f, prologue);
            if (!save && !room) { left.add(i + " at " + h(i.getAddress()) + " stays on the stack across the earlier call"); continue; }
            if (!save) rooms.add(t + " at " + h(i.getAddress()));
          }
        }
        else if (m.equals("POP")) d += 4;
        else if (t.matches("ADD ESP,0x[0-9a-f]+")) d += Integer.decode(t.substring(8));
        else if (t.matches("SUB ESP,0x[0-9a-f]+")) {
          int n = Integer.decode(t.substring(8));
          if (d < n) { left.add(t + " at " + h(i.getAddress()) + " stays on the stack across the earlier call"); continue; }
          d -= n;
        }
        else if (t.matches("LEA ESP,\\[ESP( \\+ 0x0)?\\]")) { }  // padding before a loop: no change
        else if (writesSp(i)) { left.add("a stack adjustment at " + h(i.getAddress()) + " before the earlier call"); continue; }
        if (i.getAddress().equals(f.getEntryPoint())) {
          if (d != 0) left.add(d + " bytes taken off the stack before the earlier call were never pushed in the function");
          continue;
        }
        surviving(i, f, prologue, popped, d, active, done, visits, left, rooms);
      }
      finally { active.remove(i.getAddress()); }
    }
  }

  /** the frame MSVC sets up at the entry, nothing of it an argument: the prologue's saves and, from the entry on, the
   *  SEH frame (PUSH -1; PUSH handler; MOV EAX,FS:[0]; PUSH EAX; MOV FS:[0],ESP), room for locals (SUB ESP,N; AND
   *  ESP,N; PUSH ECX; MOV EAX,N + CALL __alloca_probe), MOV EBP,ESP and the saves after them */
  Set<Address> frameSetup(Function f, Set<Address> prologue) {
    Set<Address> out = new HashSet<>(prologue);
    // the SEH frame in any of the orders MSVC writes it (MOV EAX,FS:[0] first or after PUSH -1), or the CRT's
    // PUSH size; PUSH scopetable; CALL __SEH_prolog4
    List<Instruction> head = new ArrayList<>();
    for (Instruction p = currentProgram.getListing().getInstructionAt(f.getEntryPoint()); p != null && head.size() < 14; p = p.getNext()) head.add(p);
    boolean sehFrame = head.stream().anyMatch(x -> x.toString().equals("MOV EAX,FS:[0x0]"))
        && head.stream().anyMatch(x -> x.toString().equals("MOV dword ptr FS:[0x0],ESP"));
    // ... or PUSH size; MOV EAX,handler; CALL __EH_prolog3
    boolean sehHelper = head.size() >= 3 && head.get(0).toString().matches("PUSH 0x[0-9a-f]+")
        && head.get(1).toString().matches("(PUSH|MOV EAX,) ?0x[0-9a-f]+") && head.get(2).getFlowType().isCall()
        && head.get(2).getFlows().length == 1
        && String.valueOf(currentProgram.getFunctionManager().getFunctionAt(head.get(2).getFlows()[0])).matches(".*(SEH|EH)_prolog.*");
    boolean fsLoaded = false, fsSet = false;  // PUSHes of the frame only before it is linked (MOV FS:[0],ESP)
    boolean neutral = false;  // an instruction of the body seen (a register load): from then on only SUB/AND ESP
    for (Instruction p = currentProgram.getListing().getInstructionAt(f.getEntryPoint()); p != null && out.size() < 32;
         p = p.getNext()) {
      String t = p.toString(), m = p.getMnemonicString();
      Instruction n = p.getNext();
      int k = head.indexOf(p);
      // the SEH steps before the frame is linked are the frame's even after a register load among them
      boolean seh = (sehFrame && !fsSet && (t.equals("PUSH -0x1") || t.equals("MOV EAX,FS:[0x0]")
                                            || t.equals("MOV dword ptr FS:[0x0],ESP") || t.matches("PUSH 0x[0-9a-f]+")
                                            || (t.equals("PUSH EAX") && fsLoaded)))
          || (!neutral && sehHelper && k >= 0 && k <= 2);
      if (t.equals("MOV EAX,FS:[0x0]")) fsLoaded = true;
      if (t.equals("MOV dword ptr FS:[0x0],ESP")) fsSet = true;
      boolean room = t.matches("(SUB|AND) ESP,-?0x[0-9a-f]+")
          || (!neutral && (t.equals("PUSH ECX") || (t.matches("MOV EAX,0x[0-9a-f]+") && n != null && allocaProbe(n))))
          || allocaProbe(p);
      boolean save = !neutral && (t.matches("PUSH (EBP|EBX|ESI|EDI)") || t.equals("MOV EBP,ESP") || t.equals("MOV EDI,EDI"));
      if (prologue.contains(p.getAddress()) || seh || room || save) { out.add(p.getAddress()); continue; }
      // a register load or test between the frame's steps (AND ESP,-16; MOV EAX,[EBP+8]; SUB ESP,0x74): no stack
      // change, the walk goes on - but no PUSH after it is the frame's any more
      if (m.equals("PUSH") || m.equals("POP") || writesSp(p) || !p.getFlowType().isFallthrough() || p.getFlowType().isCall())
        break;
      neutral = true;
    }
    return out;
  }

  boolean allocaProbe(Instruction i) {
    if (!i.getFlowType().isCall() || i.getFlows().length != 1) return false;
    Function g = currentProgram.getFunctionManager().getFunctionAt(i.getFlows()[0]);
    return g != null && g.getName().toLowerCase().contains("alloca_probe");
  }

  /** nothing but the prologue's saves between the entry and this instruction */
  boolean afterPrologue(Instruction i, Function f, Set<Address> prologue) {
    for (Instruction p = currentProgram.getListing().getInstructionAt(f.getEntryPoint()); p != null; p = p.getNext()) {
      if (p.getAddress().equals(i.getAddress())) return true;
      if (!prologue.contains(p.getAddress())) return false;
    }
    return false;
  }

  /** the stack is back at the entry's depth at every RET (and jump out of the function) on every path, and paths
   *  meet at one depth, when `call` removes `purge` bytes: what the function reserved it then freed itself, so the
   *  call took exactly those bytes. False when anything is not known (another call's purge, MOV ESP,EBP, LEAVE,
   *  AND ESP, a computed jump) */
  boolean balancedWith(Function f, Instruction call, int purge) throws Exception {
    Map<Address, Integer> depth = new HashMap<>();
    Deque<Instruction> work = new ArrayDeque<>();
    Instruction entry = currentProgram.getListing().getInstructionAt(f.getEntryPoint());
    if (entry == null) return false;
    depth.put(entry.getAddress(), 0); work.add(entry);
    FunctionManager fm = currentProgram.getFunctionManager();
    for (int steps = 0; !work.isEmpty(); steps++) {
      if (steps > 20000) return false;
      Instruction i = work.poll();
      int d = depth.get(i.getAddress());
      String m = i.getMnemonicString(), t = i.toString();
      List<Address> next = new ArrayList<>();
      if (i.getFlowType().isCall()) {
        Address[] to = i.getFlows();
        Function g = to.length == 1 ? fm.getFunctionAt(to[0]) : null;
        if (g != null && g.hasNoReturn()) continue;  // a throw: what it leaves on the stack is never freed
        int p = i.getAddress().equals(call.getAddress()) ? purge : callPurge(i);
        if (p < 0) return false;
        d -= p;
        if (i.getFallThrough() == null) return false;
        next.add(i.getFallThrough());
      }
      else if (m.equals("RET")) { if (d != 0) return false; continue; }
      else {
        if (m.equals("PUSH")) { if ((i.getByte(0) & 0xff) == 0x66) return false; d += 4; }
        else if (m.equals("POP")) d -= 4;
        else if (m.equals("PUSHFD")) d += 4;
        else if (m.equals("POPFD")) d -= 4;
        else if (t.matches("SUB ESP,0x[0-9a-f]+")) d += Integer.decode(t.substring(8));
        else if (t.matches("ADD ESP,0x[0-9a-f]+")) d -= Integer.decode(t.substring(8));
        else if (t.matches("LEA ESP,\\[ESP( \\+ 0x0)?\\]")) { }
        else if (writesSp(i)) return false;
        if (i.getFlowType().isJump()) {
          Address[] to = i.getFlows();
          if (to.length == 0) return false;
          for (Address a : to)
            if (f.getBody().contains(a)) next.add(a);
            else if (d != 0) return false;  // a tail jump out of the function
        }
        else if (i.getFlowType().isTerminal()) return false;
        if (i.getFallThrough() != null) next.add(i.getFallThrough());
      }
      for (Address a : next) {
        if (!f.getBody().contains(a)) { if (d != 0) return false; continue; }
        Integer seen = depth.get(a);
        if (seen != null) { if (seen != d) return false; continue; }
        Instruction n = currentProgram.getListing().getInstructionAt(a);
        if (n == null) return false;
        depth.put(a, d); work.add(n);
      }
    }
    return true;
  }

  JsonObject indirectSuggestion(Instruction call, JsonObject options) throws Exception {
    String assumption = str(options, "convention", null), requested = str(options, "iface", null);
    JsonObject o = callSiteInfo(call);
    Function f = currentProgram.getFunctionManager().getFunctionContaining(call.getAddress());
    JsonArray why = new JsonArray(), evidence = new JsonArray();
    o.add("reasons", why); o.add("evidence", evidence);
    if (currentProgram.getDefaultPointerSize() != 4 || !currentProgram.getLanguageID().toString().startsWith("x86:")) {
      why.add("automatic stack-argument inspection supports x86 32-bit only"); o.addProperty("status", "ambiguous"); return o;
    }
    StackPaths paths = stackPaths(call, f);
    JsonObject ps = new JsonObject(); JsonArray counts = new JsonArray();
    for (int n : paths.counts) counts.add(n / 4);
    ps.addProperty("paths", paths.paths); ps.add("word_counts", counts);
    ps.addProperty("complete", paths.problems.isEmpty()); o.add("stack_paths", ps);
    for (String s : paths.evidence) evidence.add(s);
    JsonObject com = comEvidence(call, requested);
    o.add("object", com);
    int bytes = paths.counts.size() == 1 ? paths.counts.iterator().next() : 0;
    boolean methodKnown = com.has("prototype");
    boolean manual = options.has("argc");
    String prototype = null, guess = assumption;
    if (methodKnown) {
      bytes = com.get("argument_words").getAsInt() * 4;
      guess = com.has("convention") ? com.get("convention").getAsString() : "__stdcall";
      if ("__thiscall".equals(guess)) bytes -= 4;  // this in ECX: one word less on the stack
      prototype = com.get("prototype").getAsString();
      evidence.add("COM " + com.get("interface").getAsString() + "::" + com.get("method").getAsString()
          + ": arity from " + com.get("method_source").getAsString() + ", this matched");
      if (assumption != null && !assumption.equals(guess)) why.add("convention conflicts with known COM method");
      // the pushes, where every path is known, must be the method's arguments: a cube texture's GetCubeMapSurface
      // through a local typed as a plain texture shows up here
      if (paths.problems.isEmpty() && paths.counts.size() == 1 && paths.counts.iterator().next() != bytes)
        why.add("pushed " + paths.counts.iterator().next() / 4 + " words, the method takes " + bytes / 4);
      if (manual && options.get("argc").getAsInt() != com.get("argument_words").getAsInt()) why.add("manual argc conflicts with interface method");
    }
    else if (manual) {
      bytes = options.get("argc").getAsInt() * 4;
      evidence.add("argument count explicitly supplied: " + bytes / 4);
    }
    else {
      for (String s : paths.problems) why.add(s);
      if (bytes == 0) why.add("no PUSH arguments recovered (zero arguments or reserved stack area)");
    }
    if (com.has("interface_conflict")) why.add("explicit interface conflicts with the object's type");
    if (methodKnown && com.has("type_is_guess") && !options.has("iface")
        && !(paths.problems.isEmpty() && paths.counts.size() == 1 && paths.counts.iterator().next() == bytes))
      why.add("the object's interface is only the decompiler's type for a local; the pushes do not confirm the method");
    if (requested != null && !methodKnown) why.add("interface method or matching COM this not proved at this call");
    o.addProperty("pushed_bytes", paths.counts.size() == 1 ? paths.counts.iterator().next() : 0);
    o.addProperty("argument_words", bytes / 4);
    Instruction next = call.getNext();
    int cleanup = 0;
    // the caller's ADD ESP may come a few instructions later (MOV EDX,[EDI+0x44]; ADD ESP,0x20): look past what
    // neither branches nor touches the stack
    for (int k = 0; k < 4 && next != null && f.getBody().contains(next.getAddress()); k++) {
      if (next.getMnemonicString().equals("ADD") && next.getDefaultOperandRepresentation(0).equals("ESP") && next.getScalar(1) != null) {
        cleanup = (int) next.getScalar(1).getUnsignedValue();
        break;
      }
      if (next.getFlowType().isJump() || next.getFlowType().isCall() || next.getFlowType().isTerminal() || writesSp(next)
          || next.toString().contains("ESP") || branchEntry(next, f)) break;
      next = next.getNext();
    }
    o.addProperty("following_add_esp", cleanup);
    boolean epilogue = cleanup > 0 && epilogueAfter(next.getNext(), f);
    if (!methodKnown && !manual && epilogue) why.add("ADD ESP may release locals in the epilogue, not call arguments");
    else if (!epilogue && cleanup > 0 && cleanup != bytes) why.add("caller cleanup differs from recovered argument bytes");
    else if (!epilogue && cleanup > 0 && "__stdcall".equals(guess)) why.add("caller cleanup conflicts with stdcall");
    if (!methodKnown) {
      // a function pointer (no vtable shape) whose caller pops exactly the words every path pushed, right after the
      // call and not as an epilogue: __cdecl with that many arguments, proved by the stack itself
      boolean cdeclProved = guess == null && !com.get("com_shape").getAsBoolean() && cleanup == bytes && cleanup > 0
          && !epilogue && paths.problems.isEmpty() && paths.counts.size() == 1;
      if (cdeclProved) {
        guess = "__cdecl";
        evidence.add("the caller pops exactly the " + bytes / 4 + " pushed words: __cdecl");
      }
      else if (guess == null) {
        guess = cleanup == bytes && cleanup > 0 && !epilogue ? "__cdecl" : "__stdcall";
        why.add("calling convention unconfirmed: a vtable shape alone does not prove COM/stdcall");
      }
      else evidence.add("calling convention explicitly supplied: " + assumption);
      // room for locals the walk back from an earlier call stopped at holds only when the function frees it itself
      // (a callee that cleans takes exactly the counted words then), or for __cdecl when the caller pops exactly the
      // counted words right after the call (all of a call's arguments go at once; an EBP frame's MOV ESP,EBP proves
      // nothing either way)
      if (!manual && !paths.room.isEmpty()) {
        String at = String.join(", ", paths.room);
        boolean freed = "__cdecl".equals(guess) ? cleanup == bytes && cleanup > 0 && !epilogue : balancedWith(f, call, bytes);
        if (freed) evidence.add(("__cdecl".equals(guess) ? "the caller pops the counted words, not the room for locals ("
                                 : "the function frees the room for locals itself (") + at + "): the call takes " + bytes / 4 + " words");
        else why.add("room for locals not freed by the function itself with " + bytes / 4
            + " words taken by the call: " + at + " may hold arguments of this call");
      }
      StringJoiner args = new StringJoiner(", ");
      for (int n = 0; n < bytes / 4; n++) args.add("undefined4 arg" + n);
      if (bytes > 0 || manual) prototype = "undefined4 " + guess + " callsite(" + args + ")";
    }
    if (prototype != null) o.addProperty("suggested", prototype);
    // a call whose target Ghidra knows (an import through its IAT slot or a register loaded from it, a function the
    // analysis followed): the callee's own prototype holds, nothing for an override to add
    Function callee = knownCallee(call);
    if (callee != null) {
      o.addProperty("callee", callee.getName(true));
      o.addProperty("callee_prototype", callee.getSignature().getPrototypeString());
    }
    o.addProperty("status", o.get("override_count").getAsInt() > 0 ? "overridden" : callee != null ? "resolved"
        : why.size() == 0 && prototype != null ? "ready" : "ambiguous");
    o.addProperty("note", methodKnown ? "Interface arity includes this; SDK fallback words are not recovered argument types."
        : "Bounded incoming-path PUSH analysis; arguments/types and conventions require review.");
    return o;
  }

  /** the function an indirect call reaches when the database knows it: a call reference to a function (external or
   *  not), or a reference to a pointer slot (the IAT) whose value refers to one */
  Function knownCallee(Instruction call) {
    FunctionManager fm = currentProgram.getFunctionManager();
    Listing l = currentProgram.getListing();
    Set<Function> found = new HashSet<>();  // a table of functions (CALL [EAX*4 + table]) is no single target
    for (Reference r : call.getReferencesFrom()) {
      Address to = r.getToAddress();
      Function f = fm.getFunctionAt(to);
      if (f == null && to.isExternalAddress()) {
        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(to);
        if (s != null && s.getObject() instanceof Function ef) f = ef;
      }
      if (f == null && to.isMemoryAddress()) {
        Data d = l.getDataAt(to);
        if (d != null && d.isPointer())
          for (Reference v : d.getReferencesFrom()) {
            Function g = fm.getFunctionAt(v.getToAddress());
            if (g == null && v.getToAddress().isExternalAddress()) {
              Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(v.getToAddress());
              if (s != null && s.getObject() instanceof Function ef) g = ef;
            }
            if (g != null) f = g;
          }
      }
      if (f != null && (r.getReferenceType().isCall() || r.getReferenceType().isData() || r.getReferenceType().isRead()
          || r.getReferenceType().isIndirect())) found.add(f);
    }
    return found.size() == 1 ? found.iterator().next() : null;
  }

  JsonElement indirectCalls(JsonObject a) throws Exception {
    String conv = str(a, "convention", null);
    if (conv != null && !conv.equals("__cdecl") && !conv.equals("__stdcall"))
      throw new IllegalArgumentException("icalls: convention must be __cdecl or __stdcall");
    icallHigh.clear();  // decompilations of this request only: a callsig between requests changes them
    methodClass = null;
    int cap = limit(a, "limit", 200);
    Address at = a.has("at") ? addr(a, "at") : null;
    Function f = at == null ? null : currentProgram.getFunctionManager().getFunctionContaining(at);
    if (at != null && f == null) throw new IllegalArgumentException("icalls: no function at " + h(at));
    Instruction selected = at == null ? null : currentProgram.getListing().getInstructionAt(at);
    boolean one = selected != null && selected.getFlowType().isCall() && selected.getFlowType().isComputed();
    if (a.has("argc") && (!one || num(a, "argc", -1) < 0 || num(a, "argc", 257) > 256))
      throw new IllegalArgumentException("icalls: argc (0..256) requires one exact indirect CALL address");
    Address start = a.has("start") ? addr(a, "start") : currentProgram.getMinAddress();
    Pattern rx = Pattern.compile(str(a, "regex", ".*"), Pattern.CASE_INSENSITIVE);
    JsonArray rows = new JsonArray();
    for (Instruction i : currentProgram.getListing().getInstructions(f == null ? currentProgram.getMemory() : f.getBody(), true)) {
      if (!i.getFlowType().isCall() || !i.getFlowType().isComputed() || i.getAddress().compareTo(start) < 0 || (one && !i.getAddress().equals(at))) continue;
      if (i.getMnemonicString().startsWith("INT")) continue;  // INT 6 / INT3: a trap, no call
      Function owner = currentProgram.getFunctionManager().getFunctionContaining(i.getAddress());
      if (owner == null || !rx.matcher(owner.getName(true)).find()) continue;
      if (rows.size() >= cap) { JsonObject out = page(rows, true); out.addProperty("next", h(i.getAddress())); return out; }
      rows.add(indirectSuggestion(i, a));
    }
    return page(rows, false);
  }

  static boolean padding(byte b) { return b == (byte) 0xcc || b == (byte) 0x90 || b == 0; }

  /** {min?, limit?, code?} - ranges of executable blocks outside every function body: instructions, defined data,
   *  undefined bytes and padding (CC/90/00) in each, the first non-padding address ("entry", where mkfunc would go)
   *  and the references to the range's start. code: only ranges with instructions or non-padding undefined bytes */
  JsonElement gaps(JsonObject a) throws Exception {
    int min = num(a, "min", 1), limit = limit(a, "limit", 200);
    boolean codeOnly = a.has("code") && a.get("code").getAsBoolean();
    AddressSet all = new AddressSet();
    for (MemoryBlock b : currentProgram.getMemory().getBlocks())
      if (b.isExecute() && b.isInitialized()) all.add(b.getStart(), b.getEnd());
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) all.delete(f.getBody());
    Listing l = currentProgram.getListing();
    Memory mem = currentProgram.getMemory();
    JsonArray r = new JsonArray();
    long totalBytes = 0, padBytes = 0, dataBytes = 0, codeBytes = 0, undefBytes = 0;
    int n = 0;
    for (AddressRange rg : all) {
      long size = rg.getLength();
      int instr = 0;
      long data = 0, undef = 0, pad = 0;
      Address entry = null;
      for (Address x = rg.getMinAddress(); x != null && x.compareTo(rg.getMaxAddress()) <= 0; ) {
        CodeUnit cu = l.getCodeUnitContaining(x);
        long len = cu == null ? 1 : Math.max(1, cu.getMaxAddress().subtract(x) + 1);
        if (cu instanceof Instruction) { instr++; codeBytes += len; if (entry == null) entry = x; }
        else if (cu instanceof Data && ((Data) cu).isDefined()) data += len;
        else if (padding(mem.getByte(x))) pad++;
        else { undef++; if (entry == null) entry = x; }
        Address next = x.addNoWrap(len);
        if (next.compareTo(x) <= 0) break;
        x = next;
      }
      totalBytes += size; padBytes += pad; dataBytes += data; undefBytes += undef;
      if (size < min || (codeOnly && instr == 0 && undef == 0)) continue;
      n++;
      if (r.size() >= limit) continue;
      JsonObject o = new JsonObject();
      o.addProperty("start", h(rg.getMinAddress()));
      o.addProperty("end", h(rg.getMaxAddress()));
      o.addProperty("size", size);
      o.addProperty("instructions", instr);
      o.addProperty("data", data);
      o.addProperty("undefined", undef);
      o.addProperty("padding", pad);
      if (entry != null) o.addProperty("entry", h(entry));
      JsonArray refs = new JsonArray();
      for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(rg.getMinAddress())) {
        if (refs.size() >= 5) break;
        Function f = currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
        refs.add(h(ref.getFromAddress()) + (f != null ? " " + f.getName(true) : ""));
      }
      o.add("refs", refs);
      r.add(o);
    }
    JsonObject o = page(r, n > limit);
    JsonObject t = new JsonObject();
    t.addProperty("ranges", n);
    t.addProperty("bytes", totalBytes);
    t.addProperty("padding", padBytes);
    t.addProperty("data", dataBytes);
    t.addProperty("undefined", undefBytes);
    t.addProperty("instruction_bytes", codeBytes);
    o.add("total", t);
    return o;
  }

  /** {at, parent | data: true} - a function that is really a piece of another one (a split-off tail, a switch case)
   *  is removed and the parent's body recomputed from its flow; with data the function is removed and its bytes
   *  cleared (data that was disassembled). No function at "at" with a parent given: only the parent's body is
   *  recomputed. Journaled as "address,merge,<parent|data>," - rt apply replays it; there is no undo */
  JsonElement merge(JsonObject a) throws Exception {
    Address x = addr(a, "at");
    boolean data = a.has("data") && a.get("data").getAsBoolean();
    if (data == a.has("parent")) throw new IllegalArgumentException("merge: give parent (an address) or data: true");
    FunctionManager fm = currentProgram.getFunctionManager();
    Function f = fm.getFunctionAt(x);
    JsonObject o = new JsonObject();
    o.addProperty("address", h(x));
    if (data) {
      if (f == null) throw new IllegalArgumentException("no function at " + h(x));
      AddressSetView body = f.getBody();
      fm.removeFunction(x);
      for (AddressRange rg : body) currentProgram.getListing().clearCodeUnits(rg.getMinAddress(), rg.getMaxAddress(), false);
      o.addProperty("cleared", body.getNumAddresses());
      log(x, "merge", "data", "");
      return o;
    }
    Address px = addr(a, "parent");
    Function p = fm.getFunctionAt(px);
    if (p == null) throw new IllegalArgumentException("no function at the parent " + h(px));
    if (p == f) throw new IllegalArgumentException("merge: the fragment is the parent");
    if (f != null) fm.removeFunction(x);
    long before = p.getBody().getNumAddresses();
    CreateFunctionCmd.fixupFunctionBody(currentProgram, p, monitor);
    o.addProperty("removed", f != null);
    o.add("parent", funcBrief(p));
    o.addProperty("parent_size_before", before);
    o.addProperty("contains", p.getBody().contains(x));
    log(x, "merge", h(px), "");
    return o;
  }

  // ---------- dump_state: the program's state as JSON lines, for comparing two databases of one binary ----------
  //   {"k":"func", entry, name, body, sig, sig_source, cc, custom, storage, purge, thunk}
  //   {"k":"sym", addr, type, name, source}     every symbol not made by Ghidra's defaults
  //   {"k":"cmt", addr, type, text}             every comment
  //   {"k":"data", addr, type, len}             every defined data item
  //   {"k":"dtype", path, len, desc}            every data type of the program's own manager (fields for composites)
  // A read through the running bridge: rt rebuild-check needs no exclusive hold on a database others are using.

  /** {out: file} */
  JsonElement dumpState(JsonObject a) throws Exception {
    Path file = Paths.get(str(a, "out", ""));
    if (str(a, "out", "").isEmpty()) throw new IllegalArgumentException("dump_state: out (a file)");
    Gson gs = new GsonBuilder().disableHtmlEscaping().create();
    Listing l = currentProgram.getListing();
    int n = 0;
    try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(file, StandardCharsets.UTF_8))) {
      for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
        JsonObject o = new JsonObject();
        o.addProperty("k", "func");
        o.addProperty("entry", f.getEntryPoint().toString());
        o.addProperty("name", f.getName(true));
        StringBuilder bd = new StringBuilder();
        for (AddressRange r : f.getBody()) bd.append(r.getMinAddress()).append('-').append(r.getMaxAddress()).append(' ');
        o.addProperty("body", bd.toString().trim());
        o.addProperty("sig", f.getSignature().getPrototypeString(true));
        o.addProperty("sig_source", f.getSignatureSource().toString());
        o.addProperty("cc", String.valueOf(f.getCallingConventionName()));
        o.addProperty("custom", f.hasCustomVariableStorage());
        JsonArray st = new JsonArray();
        st.add("return: " + f.getReturn().getVariableStorage());
        for (Parameter p : f.getParameters()) st.add(p.getName() + ": " + p.getDataType().getName() + " " + p.getVariableStorage());
        o.add("storage", st);
        o.addProperty("purge", f.getStackPurgeSize());
        o.addProperty("thunk", f.isThunk());
        o.addProperty("fixup", f.getCallFixup());
        w.println(gs.toJson(o)); n++;
      }
      for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
        if (s.getSource() == SourceType.DEFAULT) continue;
        JsonObject o = new JsonObject();
        o.addProperty("k", "sym");
        o.addProperty("addr", s.getAddress().toString());
        o.addProperty("type", s.getSymbolType().toString());
        o.addProperty("name", s.getName(true));
        o.addProperty("source", s.getSource().toString());
        w.println(gs.toJson(o)); n++;
      }
      String[] names = { "eol", "pre", "post", "plate", "repeatable" };
      int[] types = { CodeUnit.EOL_COMMENT, CodeUnit.PRE_COMMENT, CodeUnit.POST_COMMENT, CodeUnit.PLATE_COMMENT,
                       CodeUnit.REPEATABLE_COMMENT };
      for (int i = 0; i < types.length; i++)
        for (AddressIterator it = l.getCommentAddressIterator(types[i], currentProgram.getMemory(), true); it.hasNext(); ) {
          Address x = it.next();
          String t = l.getComment(types[i], x);
          if (t == null) continue;
          JsonObject o = new JsonObject();
          o.addProperty("k", "cmt"); o.addProperty("addr", x.toString()); o.addProperty("type", names[i]); o.addProperty("text", t);
          w.println(gs.toJson(o)); n++;
        }
      for (DataIterator di = l.getDefinedData(true); di.hasNext(); ) {
        Data d = di.next();
        JsonObject o = new JsonObject();
        o.addProperty("k", "data"); o.addProperty("addr", d.getAddress().toString());
        o.addProperty("type", d.getDataType().getPathName()); o.addProperty("len", d.getLength());
        w.println(gs.toJson(o)); n++;
      }
      // code outside every function (rt code), as runs of instructions
      FunctionManager fm = currentProgram.getFunctionManager();
      Address runAt = null, runEnd = null;
      for (Instruction i : l.getInstructions(true)) {
        if (fm.getFunctionContaining(i.getAddress()) != null) continue;
        if (runAt != null && i.getAddress().equals(runEnd.next())) { runEnd = i.getMaxAddress(); continue; }
        if (runAt != null) { w.println(gs.toJson(codeRun(runAt, runEnd))); n++; }
        runAt = i.getAddress(); runEnd = i.getMaxAddress();
      }
      if (runAt != null) { w.println(gs.toJson(codeRun(runAt, runEnd))); n++; }
      // the data references - what rt asm writes through labels (dataref adds, dataref --clear removes)
      for (Address f : currentProgram.getReferenceManager().getReferenceSourceIterator(currentProgram.getMemory(), true))
        for (Reference r : currentProgram.getReferenceManager().getReferencesFrom(f)) {
          if (!r.getToAddress().isMemoryAddress() || r.getReferenceType().isFlow()) continue;
          JsonObject o = new JsonObject();
          o.addProperty("k", "ref"); o.addProperty("from", f.toString()); o.addProperty("op", r.getOperandIndex());
          o.addProperty("to", r.getToAddress().toString());
          w.println(gs.toJson(o)); n++;
        }
      for (Iterator<DataType> dts = currentProgram.getDataTypeManager().getAllDataTypes(); dts.hasNext(); ) {
        DataType dt = dts.next();
        JsonObject o = new JsonObject();
        o.addProperty("k", "dtype"); o.addProperty("path", dt.getPathName()); o.addProperty("len", dt.getLength());
        StringBuilder desc = new StringBuilder();
        if (dt instanceof Composite c)
          for (DataTypeComponent m : c.getDefinedComponents())
            desc.append(m.getOffset()).append(':').append(m.getFieldName()).append(':').append(m.getDataType().getPathName()).append("; ");
        else if (dt instanceof TypeDef td) desc.append("= ").append(td.getDataType().getPathName());
        else if (dt instanceof ghidra.program.model.data.Enum en)
          for (String nm : en.getNames()) desc.append(nm).append('=').append(en.getValue(nm)).append("; ");
        else if (dt instanceof FunctionDefinition fd) desc.append(fd.getPrototypeString());
        o.addProperty("desc", desc.toString());
        w.println(gs.toJson(o)); n++;
      }
    }
    JsonObject o = new JsonObject();
    o.addProperty("out", file.toString()); o.addProperty("records", n);
    return o;
  }

  // ---------- export_asm: the program as a MASM project that must assemble back to the same bytes ----------
  // Every byte is emitted as it is (db), except the fields the database says are references: those are written
  // through labels (dd L+off absolute, dd imagerel L+off for an RVA, dd/db L+off - ($+n) relative), so the image
  // comes out identical only if the code units, their bytes and the references agree with the original - and,
  // assembled at another base or layout, it runs only if every address is one of those references.

  static final class AsmField { int pos, size; String kind; Address to; long off; }

  /** {out: directory, comments: bool, chunk: units per include file} -> writes <out>/program.asm, <out>/part_NNN.inc,
   *  <out>/export.json (counts, unmatched references, address-like values without a reference) */
  JsonElement exportAsm(JsonObject a) throws Exception {
    Path out = Paths.get(str(a, "out", ""));
    if (str(a, "out", "").isEmpty()) throw new IllegalArgumentException("export_asm: out (a directory)");
    boolean comments = !a.has("comments") || a.get("comments").getAsBoolean();
    int chunk = num(a, "chunk", 40000);
    Files.createDirectories(out);
    Memory mem = currentProgram.getMemory();
    Listing l = currentProgram.getListing();
    ReferenceManager rm = currentProgram.getReferenceManager();
    long base = currentProgram.getImageBase().getOffset();
    List<MemoryBlock> blocks = new ArrayList<>();
    for (MemoryBlock b : mem.getBlocks())
      // the file's sections only: not the headers, not blocks Ghidra makes for the OS (tdb: the FS segment)
      if (b.isLoaded() && !b.isOverlay() && b.getStart().getAddressSpace().isMemorySpace() && !b.getName().equals("Headers")
          && b.getStart().getOffset() >= base && b.getStart().getOffset() - base < 0x10000000L)
        blocks.add(b);
    AddressSet image = new AddressSet();
    for (MemoryBlock b : blocks) image.add(b.getStart(), b.getEnd());
    long lo = image.getMinAddress().getOffset(), hi = image.getMaxAddress().getOffset();

    // pass 1: the fields of every code unit and the anchors (code unit starts) they point into
    Map<Address, List<AsmField>> fields = new HashMap<>();
    TreeSet<Address> anchors = new TreeSet<>();
    JsonArray unmatched = new JsonArray(), loose = new JsonArray();
    int nHdr = 0, nText = 0;
    JsonArray textLike = new JsonArray(), insideRefs = new JsonArray();
    TreeMap<String, Integer> insideKinds = new TreeMap<>();
    int nUnmatched = 0, nLoose = 0, nAbs = 0, nRel32 = 0, nRel8 = 0, nRva = 0, nOutside = 0, units = 0;
    for (MemoryBlock b : blocks) {
      if (!b.isInitialized()) continue;
      for (CodeUnit cu : l.getCodeUnits(new AddressSet(b.getStart(), b.getEnd()), true)) {
        units++;
        Address s = cu.getMinAddress();
        int n = cu.getLength();
        byte[] by = new byte[n];
        mem.getBytes(s, by);
        List<AsmField> fl = new ArrayList<>();
        Set<Address> from = new LinkedHashSet<>();
        if (cu instanceof Instruction) from.add(s);
        else for (Address f : rm.getReferenceSourceIterator(new AddressSet(s, cu.getMaxAddress()), true)) from.add(f);
        for (Address f : from)
          for (Reference r : rm.getReferencesFrom(f)) {
            Address to = r.getToAddress();
            if (!to.isMemoryAddress() || r.getReferenceType().isFallthrough()) continue;
            RefType t = r.getReferenceType();
            // a JMP [ECX*4 + table]: its case targets are in the table's data, not in the instruction - but the table's
            // own address may be (then it is an absolute field like any other)
            boolean computed = cu instanceof Instruction && (t.isComputed() || t.isIndirect()) && t.isFlow();
            if (computed) {
              int p = -1;
              for (int k = n - 4; k >= 1 && p < 0; k--) if (le(by, k) == (int) to.getOffset() && !taken(fl, k)) p = k;
              if (p < 0) continue;
            }
            // the PE header (MZ/PE fields read by the CRT): the linker's own, reached through ___ImageBase
            boolean hdr = to.getOffset() >= base && to.getOffset() < lo;
            if (!image.contains(to) && !hdr) { nOutside++; continue; }
            long v = to.getOffset();
            int at = (int) f.subtract(s);
            AsmField hit = null;
            if (cu instanceof Instruction) {
              if (t.isFlow() && !t.isComputed()) {
                long next = s.getOffset() + n;
                if (n >= 5 && le(by, n - 4) == (int) (v - next)) hit = field(n - 4, 4, "rel", to);
                else if (n >= 2 && by[n - 1] == (byte) (v - next) && v - next >= -128 && v - next <= 127) hit = field(n - 1, 1, "rel", to);
              }
              if (hit == null)
                for (int p = n - 4; p >= 1 && hit == null; p--) if (le(by, p) == (int) v && !taken(fl, p)) hit = field(p, 4, "abs", to);
            }
            else if (at + 4 <= n) {
              if (le(by, at) == (int) v) hit = field(at, 4, "abs", to);
              else if (le(by, at) == (int) (v - base)) hit = field(at, 4, "rva", to);
              // a "pointer" whose bytes read as 3 characters and NUL (CUT) and land inside something, not at its start:
              // text Ghidra typed as a pointer? Moved with the image it would no longer read so - listed for review
              // (every image address 0x00xxxxxx reads so; a real pointer usually goes to the start of a unit)
              CodeUnit tu = l.getCodeUnitContaining(to);
              if (hit != null && hit.kind.equals("abs") && by[at + 3] == 0 && printable(by[at]) && printable(by[at + 1])
                  && printable(by[at + 2]) && tu != null && !tu.getMinAddress().equals(to)
                  && currentProgram.getFunctionManager().getFunctionAt(to) == null) {
                nText++;
                if (textLike.size() < 5000)
                  textLike.add(h(f) + " '" + (char) by[at] + (char) by[at + 1] + (char) by[at + 2] + "' -> " + h(to));
              }
            }
            if (hit == null || taken(fl, hit.pos)) {
              if (hit == null) {
                nUnmatched++;
                if (unmatched.size() < 2000) unmatched.add(h(f) + " -> " + h(to) + " " + t + " " + cu);
              }
              continue;
            }
            fl.add(hit);
            if (hdr) { hit.kind = hit.kind.equals("abs") ? "hdr" : hit.kind; hit.off = to.getOffset() - base; nHdr++; continue; }
            anchors.add(anchorOf(l, to));
            // a reference into the middle of a unit: a field of a struct or an array element is usual, a pointer into
            // a string, an instruction or a scalar may be a value that is no address at all (CUT) - listed by kind
            CodeUnit inside = l.getCodeUnitContaining(to);
            if (inside != null && !inside.getMinAddress().equals(to)) {
              String key = (cu instanceof Instruction ? "code" : "data") + " -> " + unitKind(inside);
              insideKinds.merge(key, 1, Integer::sum);
              if (insideRefs.size() < 50000) insideRefs.add(key + " " + h(f) + " " + hit.kind + " -> " + h(to) + " in " + h(inside.getMinAddress()));
            }
            switch (hit.kind) { case "abs" -> nAbs++; case "rva" -> nRva++; default -> { if (hit.size == 4) nRel32++; else nRel8++; } }
          }
        if (!fl.isEmpty()) { fl.sort(Comparator.comparingInt(x -> x.pos)); fields.put(s, fl); }
        // address-like values the database has no reference for: a shifted image breaks on them
        if (cu instanceof Instruction ins) {
          for (int op = 0; op < ins.getNumOperands(); op++)
            for (Object obj : ins.getOpObjects(op))
              if (obj instanceof Scalar sc && sc.bitLength() == 32) {
                long v = sc.getUnsignedValue();
                if (addrLike(image, base, lo, hi, s, v) && bareField(fl, by, (int) v)) {
                  nLoose++;
                  if (loose.size() < 5000) loose.add(h(s) + " " + ins + " (" + String.format("0x%08x", v) + ")");
                }
              }
        }
        else if (cu instanceof Data d && d.isDefined() && !d.hasStringValue() && !b.getName().equals(".rsrc")
                 && !(d.getDataType() instanceof Array ar && ar.getDataType() instanceof CharDataType))
          for (int p = (int) ((4 - s.getOffset() % 4) % 4); p + 4 <= n; p += 4) {
            long v = le(by, p) & 0xffffffffL;
            if (addrLike(image, base, lo, hi, s, v) && !taken(fl, p)) {
              nLoose++;
              if (loose.size() < 5000) loose.add(h(s.add(p)) + " data " + String.format("0x%08x", v) + " in " + cu.getMnemonicString());
            }
          }
      }
    }
    // undefined bytes: aligned words wholly inside undefined code units
    for (MemoryBlock b : blocks) {
      // code sections: what is undefined there is alignment filler (8D 49 00, CC), not data
      if (!b.isInitialized() || b.isExecute() || b.getName().equals(".rsrc")) continue;
      byte[] w = new byte[4];
      for (long x = (b.getStart().getOffset() + 3) & ~3L; x + 3 <= b.getEnd().getOffset(); x += 4) {
        Address ax = b.getStart().getNewAddress(x);
        if (l.getDefinedDataContaining(ax) != null || l.getInstructionContaining(ax) != null
            || l.getDefinedDataContaining(ax.add(3)) != null || l.getInstructionContaining(ax.add(3)) != null) continue;
        mem.getBytes(ax, w);
        long v = le(w, 0) & 0xffffffffL;
        if (addrLike(image, base, lo, hi, ax, v)) {
          nLoose++;
          if (loose.size() < 5000) loose.add(h(ax) + " undefined " + String.format("0x%08x", v));
        }
      }
    }
    // the places the scan above does not look at: unaligned words in data, undefined bytes at any offset and in code
    // sections - listed apart (most of them are a run of bytes that happens to read as an address)
    JsonArray looseOdd = new JsonArray();
    int nLooseOdd = 0;
    for (MemoryBlock b : blocks) {
      if (!b.isInitialized() || b.getName().equals(".rsrc")) continue;
      ByteArrayOutputStream run = new ByteArrayOutputStream();
      Address runAt = null;
      for (CodeUnit cu : l.getCodeUnits(new AddressSet(b.getStart(), b.getEnd()), true)) {
        Address s = cu.getMinAddress();
        boolean undef = cu instanceof Data d0 && !d0.isDefined();
        if (undef) {
          if (runAt == null) runAt = s;
          run.write(mem.getByte(s));
          continue;
        }
        nLooseOdd += oddWords(runAt, run.toByteArray(), b.isExecute(), image, base, lo, hi, looseOdd, "undefined");
        run.reset(); runAt = null;
        if (cu instanceof Data d && d.isDefined() && !d.hasStringValue()
            && !(d.getDataType() instanceof Array ar && ar.getDataType() instanceof CharDataType)) {
          byte[] by = new byte[cu.getLength()];
          mem.getBytes(s, by);
          List<AsmField> fl = fields.getOrDefault(s, List.of());
          for (int p = 0; p + 4 <= by.length; p++) {
            if ((s.getOffset() + p) % 4 == 0 || taken(fl, p)) continue;
            long v = le(by, p) & 0xffffffffL;
            if (addrLike(image, base, lo, hi, s, v)) {
              nLooseOdd++;
              if (looseOdd.size() < 20000) looseOdd.add(h(s.add(p)) + " data " + String.format("0x%08x", v) + " in " + cu.getMnemonicString());
            }
          }
        }
      }
      nLooseOdd += oddWords(runAt, run.toByteArray(), b.isExecute(), image, base, lo, hi, looseOdd, "undefined");
    }
    Address entry = null;
    // the program's entry: an external entry point where a function starts (exports of data are entry points too)
    for (AddressIterator it = currentProgram.getSymbolTable().getExternalEntryPointIterator(); it.hasNext(); ) {
      Address e = it.next();
      if (image.contains(e) && currentProgram.getFunctionManager().getFunctionAt(e) != null) { entry = e; break; }
    }
    if (entry != null) anchors.add(anchorOf(l, entry));

    // a layout shift: 16 bytes of INT3 before k functions spread over the code, each where nothing falls through into
    // it (filler or a jump/return before), within the room the code section has before the next one. Every reference
    // to the code behind a point - rel32 between functions, pointers in data, addresses in instructions - must follow
    TreeSet<Address> pads = new TreeSet<>();
    int shift = num(a, "shift", 0);
    if (shift > 0) {
      MemoryBlock code = null, next = null;
      for (MemoryBlock b : blocks) if (b.isExecute()) code = b;
      for (MemoryBlock b : blocks) if (code != null && b.getStart().compareTo(code.getEnd()) > 0 && (next == null || b.getStart().compareTo(next.getStart()) < 0)) next = b;
      if (code == null || next == null) throw new IllegalArgumentException("export_asm shift: no code section followed by another");
      long room = next.getStart().subtract(code.getEnd()) - 1;
      shift = (int) Math.min(shift, room / 16);
      List<Address> cand = new ArrayList<>();
      for (Function f : currentProgram.getFunctionManager().getFunctions(new AddressSet(code.getStart(), code.getEnd()), true)) {
        Address e = f.getEntryPoint();
        CodeUnit before = l.getCodeUnitBefore(e);
        if (before == null) continue;
        if ((before instanceof Data d && !d.isDefined()) || (before instanceof Instruction i && !i.hasFallthrough())) cand.add(e);
      }
      for (int k = 0; k < shift && !cand.isEmpty(); k++) {
        Address e = cand.get((int) ((long) k * cand.size() / shift + cand.size() / (2L * shift)));
        pads.add(e);
        anchors.add(e);  // a label of its own: references into the code behind it go through labels anyway
      }
    }

    // the database's own names (not Ghidra's defaults or analysis) are labels too, referred to or not: the C++ side
    // names a global by its address. One inside a data unit (an element of an array, a field of a struct) splits the
    // unit's db lines there; one inside an instruction or inside a reference field cannot be had (listed)
    TreeSet<Address> labelled = new TreeSet<>(anchors);
    for (Symbol sy : currentProgram.getSymbolTable().getAllSymbols(false)) {
      SourceType src = sy.getSource();
      Address at = sy.getAddress();
      if (sy.isExternal() || src == SourceType.DEFAULT || src == SourceType.ANALYSIS || !at.isMemoryAddress() || !image.contains(at)
          || (sy.getSymbolType() != SymbolType.LABEL && sy.getSymbolType() != SymbolType.FUNCTION)) continue;
      labelled.add(at);
    }
    JsonArray innerSkipped = new JsonArray();
    int nInner = 0;

    JsonObject merges = new JsonObject();  // uninitialized tails: their own section name -> the section
    // pass 2: the text
    List<String> parts = new ArrayList<>();
    StringBuilder top = new StringBuilder();
    top.append("; ").append(currentProgram.getName()).append(" - rt export asm; image base ").append(String.format("0x%x", base)).append("\n");
    top.append(".686p\n.xmm\n.model flat\noption casemap:none\nEXTERN ___ImageBase:BYTE\n\n");
    StringBuilder sb = new StringBuilder();
    int inPart = 0, segNo = 0;
    String openSeg = null;
    for (MemoryBlock b : blocks) {
      String seg = "S" + (segNo++) + "_" + b.getName().replaceAll("\\W", "");
      String attr = b.isExecute() ? "READ EXECUTE" : b.isWrite() ? "READ WRITE" : "READ";
      String cls = b.isExecute() ? "'CODE'" : "'DATA'";
      // a section Ghidra split into blocks (initialized + uninitialized tail) stays one section: the tail as
      // uninitialized data of its own (class BSS), merged at the end of the section by the linker - not in the file
      String alias = b.getName();
      boolean split = false;
      for (MemoryBlock o2 : blocks) if (!b.isInitialized() && o2 != b && o2.isInitialized() && o2.getName().equals(b.getName())) split = true;
      if (split) {
        String bss = ".rtbss" + merges.size();
        merges.addProperty(bss, alias);
        alias = bss;
        cls = "'BSS'";
      }
      // one initialized block whose end the file does not hold (a .data larger in memory): that zero tail likewise
      Address tail = b.isInitialized() && !b.isExecute() ? zeroTail(b, l) : null;
      sb.append(seg).append(" SEGMENT PARA ").append(attr).append(" ALIAS(\"").append(alias).append("\") ").append(cls).append("\n");
      if (!b.isInitialized()) emitUninit(sb, b.getStart(), b.getEnd(), labelled);
      else {
        StringBuilder run = new StringBuilder();  // undefined bytes, gathered into db lines
        int runN = 0;
        for (CodeUnit cu : l.getCodeUnits(new AddressSet(b.getStart(), tail != null ? tail.previous() : b.getEnd()), true)) {
          Address s = cu.getMinAddress();
          boolean anchor = labelled.contains(s);
          boolean undef = cu instanceof Data d && !d.isDefined() && !fields.containsKey(s);
          TreeSet<Integer> cuts = new TreeSet<>();
          for (Address in : labelled.subSet(s, false, cu.getMaxAddress(), true)) {
            int q = (int) in.subtract(s);
            boolean inField = false;
            for (AsmField f : fields.getOrDefault(s, List.of())) inField |= q > f.pos && q < f.pos + f.size;
            if (cu instanceof Data && !inField) { cuts.add(q); nInner++; }
            else if (innerSkipped.size() < 2000) innerSkipped.add(h(in) + " inside " + (inField ? "a reference field of " : "") + unitKind(cu) + " " + h(s));
          }
          if ((anchor || !undef || runN >= 16) && runN > 0) { sb.append("  db ").append(run).append("\n"); run.setLength(0); runN = 0; }
          if (pads.contains(s)) sb.append("  db 16 dup (0CCh)  ; layout shift\n");
          if (anchor) sb.append(label(s)).append(" LABEL BYTE\n");
          int n = cu.getLength();
          byte[] by = new byte[n];
          mem.getBytes(s, by);
          if (undef) {
            if (runN > 0) run.append(',');
            run.append(hx(by[0]));
            runN++;
          }
          else {
            emitUnit(sb, l, s, by, fields.get(s), comments ? asmComment(cu.toString()) : null, cuts);
            if (++inPart >= chunk) {
              String name = String.format("part_%03d.inc", parts.size());
              Files.writeString(out.resolve(name), sb.toString(), StandardCharsets.US_ASCII);
              parts.add(name);
              sb.setLength(0);
              inPart = 0;
            }
          }
        }
        if (runN > 0) sb.append("  db ").append(run).append("\n");
        // a block shorter than its section: the rest stays to the linker (the section's own virtual size)
        if (tail != null) {
          String bss = ".rtbss" + merges.size();
          merges.addProperty(bss, alias);
          sb.append(seg).append(" ENDS\n");
          seg = seg + "_bss";
          sb.append(seg).append(" SEGMENT PARA ").append(attr).append(" ALIAS(\"").append(bss).append("\") 'BSS'\n");
          emitUninit(sb, tail, b.getEnd(), labelled);
        }
      }
      sb.append(seg).append(" ENDS\n");
    }
    if (entry != null) sb.append("PUBLIC start\nstart EQU ").append(ref(l, entry)).append("\n");
    String name = String.format("part_%03d.inc", parts.size());
    Files.writeString(out.resolve(name), sb.toString(), StandardCharsets.US_ASCII);
    parts.add(name);
    for (String p : parts) top.append("INCLUDE ").append(p).append("\n");
    top.append("END\n");
    Files.writeString(out.resolve("program.asm"), top.toString(), StandardCharsets.US_ASCII);

    JsonObject o = new JsonObject();
    o.addProperty("out", out.toString());
    o.addProperty("units", units);
    o.addProperty("labels", labelled.size());
    o.addProperty("labels_inside_units", nInner);
    o.addProperty("names_without_label", innerSkipped.size());
    o.addProperty("abs", nAbs); o.addProperty("rva", nRva); o.addProperty("rel32", nRel32); o.addProperty("rel8", nRel8);
    o.addProperty("header", nHdr);
    o.addProperty("refs_outside_image", nOutside);
    o.addProperty("unmatched", nUnmatched);
    o.addProperty("loose", nLoose);
    o.addProperty("text_like", nText);
    o.addProperty("loose_unaligned", nLooseOdd);
    if (!pads.isEmpty()) {
      JsonArray pa = new JsonArray();
      for (Address p : pads) pa.add(h(p));
      o.add("shift_points", pa);
    }
    o.addProperty("entry", h(entry));
    JsonArray bl = new JsonArray();
    for (MemoryBlock b : blocks) bl.add(b.getName() + " " + h(b.getStart()) + " " + b.getSize() + (b.isInitialized() ? "" : " uninitialized"));
    o.add("blocks", bl);
    o.addProperty("parts", parts.size());
    o.add("merges", merges);
    JsonObject full = o.deepCopy();
    full.add("unmatched_refs", unmatched);
    full.add("loose_values", loose);
    full.add("loose_unaligned_values", looseOdd);
    full.add("text_like_pointers", textLike);
    full.add("names_without_label_at", innerSkipped);
    JsonObject ik = new JsonObject();
    insideKinds.forEach(ik::addProperty);
    o.add("inside_unit", ik);
    full.add("inside_unit", ik);
    full.add("inside_unit_refs", insideRefs);
    Files.writeString(out.resolve("export.json"), new GsonBuilder().setPrettyPrinting().create().toJson(full), StandardCharsets.UTF_8);
    return o;
  }

  /** a value an image built elsewhere would have to move: inside a section, or inside the PE header */
  static boolean addrLike(AddressSet image, long base, long lo, long hi, Address any, long v) {
    return (v >= base && v < lo) || (v >= lo && v <= hi && image.contains(any.getNewAddress(v)));
  }
  static AsmField field(int pos, int size, String kind, Address to) {
    AsmField f = new AsmField(); f.pos = pos; f.size = size; f.kind = kind; f.to = to; return f;
  }
  static boolean taken(List<AsmField> fl, int p) {
    for (AsmField f : fl) if (p < f.pos + f.size && f.pos < p + 4) return true;
    return false;
  }
  /** does v stand somewhere in the instruction's bytes outside every symbolic field? (by place, not by value: two
   *  fields may hold the same address) */
  static boolean bareField(List<AsmField> fl, byte[] by, int v) {
    for (int p = 1; p + 4 <= by.length; p++) if (le(by, p) == v && !taken(fl, p)) return true;
    return false;
  }
  static int le(byte[] b, int p) {
    return (b[p] & 0xff) | (b[p + 1] & 0xff) << 8 | (b[p + 2] & 0xff) << 16 | (b[p + 3] & 0xff) << 24;
  }
  /** a listing line as a MASM comment: one line, ASCII, no backslash (MASM's line continuation) */
  static String asmComment(String t) {
    String c = t.replaceAll("[\\r\\n\\t]", " ").replaceAll("[^\\x20-\\x7e]", "?").replace('\\', '/');
    return c.length() > 120 ? c.substring(0, 120) + "..." : c;
  }
  static boolean printable(byte c) { return c >= 0x20 && c < 0x7f; }
  /** db N dup (?) from..to, a label at every anchor inside */
  static void emitUninit(StringBuilder sb, Address from, Address to, TreeSet<Address> anchors) {
    if (anchors.contains(from)) sb.append(label(from)).append(" LABEL BYTE\n");
    Address cur = from;
    for (Address an : anchors.subSet(from, false, to, true)) {
      if (an.subtract(cur) > 0) sb.append("  db ").append(an.subtract(cur)).append(" dup (?)\n");
      sb.append(label(an)).append(" LABEL BYTE\n");
      cur = an;
    }
    sb.append("  db ").append(to.subtract(cur) + 1).append(" dup (?)\n");
  }
  /** where the file's bytes of an initialized block end, if the block goes on past them in zeros (the loader's):
   *  the first address of that tail - moved to the end of a code unit that straddles it; null when there is none */
  Address zeroTail(MemoryBlock b, Listing l) throws Exception {
    Address fileEnd = null;
    for (MemoryBlockSourceInfo si : b.getSourceInfos())
      if (si.getFileBytes().isPresent() && (fileEnd == null || si.getMaxAddress().compareTo(fileEnd) > 0)) fileEnd = si.getMaxAddress();
    if (fileEnd == null || fileEnd.compareTo(b.getEnd()) >= 0) return null;
    Address t = fileEnd.next();
    CodeUnit cu = l.getCodeUnitContaining(t);
    if (cu != null && !cu.getMinAddress().equals(t)) t = cu.getMaxAddress().next();
    if (t == null || t.compareTo(b.getEnd()) > 0) return null;
    byte[] z = new byte[(int) (b.getEnd().subtract(t) + 1)];
    currentProgram.getMemory().getBytes(t, z);
    for (byte x : z) if (x != 0) return null;
    return t;
  }
  /** address-like words in a run of undefined bytes the aligned scan skipped: any offset in code sections, the
   *  unaligned ones elsewhere */
  int oddWords(Address at, byte[] run, boolean code, AddressSet image, long base, long lo, long hi, JsonArray out, String what) {
    int n = 0;
    for (int p = 0; at != null && p + 4 <= run.length; p++) {
      if (!code && (at.getOffset() + p) % 4 == 0) continue;
      long v = le(run, p) & 0xffffffffL;
      if (addrLike(image, base, lo, hi, at, v)) {
        n++;
        if (out.size() < 20000) out.add(h(at.add(p)) + " " + what + (code ? " in code " : " ") + String.format("0x%08x", v));
      }
    }
    return n;
  }
  static JsonObject codeRun(Address from, Address to) {
    JsonObject o = new JsonObject();
    o.addProperty("k", "code"); o.addProperty("addr", from.toString()); o.addProperty("len", to.subtract(from) + 1);
    return o;
  }
  static String unitKind(CodeUnit u) {
    if (u instanceof Instruction) return "instruction";
    Data d = (Data) u;
    if (!d.isDefined()) return "undefined";
    DataType t = d.getDataType();
    if (t instanceof TypeDef td) t = td.getBaseDataType();
    if (d.hasStringValue() || t instanceof AbstractStringDataType) return "string";
    if (t instanceof Structure) return "struct";
    if (t instanceof Union) return "union";
    if (t instanceof Array a) return a.getDataType() instanceof CharDataType ? "string" : "array";
    if (t instanceof Pointer) return "pointer";
    return "scalar";
  }
  static String hx(byte b) { return String.format("0%02Xh", b & 0xff); }
  static String label(Address x) { return "L" + x.toString(false); }
  static Address anchorOf(Listing l, Address to) {
    CodeUnit c = l.getCodeUnitContaining(to);
    return c == null ? to : c.getMinAddress();
  }
  /** a reference as a label expression: the start of the code unit holding it, plus the offset into it */
  static String ref(Listing l, Address to) {
    Address an = anchorOf(l, to);
    long off = to.subtract(an);
    return label(an) + (off == 0 ? "" : "+" + off);
  }
  /** a code unit's bytes, its reference fields through labels; cuts: offsets inside it that get a label of their own
   *  (never inside a field) */
  static void emitUnit(StringBuilder sb, Listing l, Address s, byte[] by, List<AsmField> fl, String comment, NavigableSet<Integer> cuts) {
    int p = 0;
    boolean first = true;
    if (fl != null)
      for (AsmField f : fl) {
        first = emitBytes(sb, s, by, p, f.pos, cuts, comment, first);
        if (cuts.contains(f.pos)) sb.append(label(s.add(f.pos))).append(" LABEL BYTE\n");
        String e = f.kind.equals("hdr") ? null : ref(l, f.to);
        switch (f.kind) {
          case "hdr" -> sb.append("  dd ___ImageBase").append(f.off == 0 ? "" : "+" + f.off);
          case "abs" -> sb.append("  dd ").append(e);
          case "rva" -> sb.append("  dd imagerel ").append(e);
          default -> sb.append(f.size == 4 ? "  dd " : "  db ").append(e).append(" - ($ + ").append(f.size).append(")");
        }
        sb.append(first && comment != null ? " ; " + s.toString(false) + " " + comment : "").append("\n");
        first = false;
        p = f.pos + f.size;
      }
    emitBytes(sb, s, by, p, by.length, cuts, comment, first);
  }
  /** db lines of by[from..to), 16 bytes a line, broken at each cut with its label; returns whether the unit's
   *  comment is still to be written */
  static boolean emitBytes(StringBuilder sb, Address s, byte[] by, int from, int to, NavigableSet<Integer> cuts, String comment, boolean first) {
    for (int k = from; k < to; ) {
      if (k > 0 && cuts.contains(k)) sb.append(label(s.add(k))).append(" LABEL BYTE\n");
      int e = Math.min(to, k + 16);
      Integer c = cuts.higher(k);
      if (c != null && c < e) e = c;
      sb.append("  db ");
      for (int j = k; j < e; j++) sb.append(j > k ? "," : "").append(hx(by[j]));
      sb.append(first && comment != null ? " ; " + s.toString(false) + " " + comment : "").append("\n");
      first = false;
      k = e;
    }
    return first;
  }
}
