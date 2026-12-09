// RETools netkit: what the .NET side of rt needs from Mono.Cecil (rt net ...).
//
//   netkit info <asm>                          runtime, references, strong name, PDB, counts (JSON)
//   netkit strings <asm> <out.jsonl>           first line {"_meta": {assembly, module, mvid}}, then every ldstr:
//                                              {"key": "<method full name>@IL_xxxx", "text"}
//   netkit patch-strings <asm> <in.jsonl> <out-asm> [--partial] [--force]
//                                              replace ldstr by {"key","text","tr"} (tr empty or absent: kept).
//                                              The whole plan is checked first: a key that matches no site
//                                              (missing), more than one (ambiguous), or a site whose text differs
//                                              (stale) - nothing is written (exit 3) unless --partial. A file
//                                              exported from another build (_meta mvid) - refused unless --force.
//                                              Output (and PDB) go to temporary files and are moved in at the end.
//
// The key is the method's full name (return type, declaring type, name, generic arity, parameter types) plus the
// IL offset: unique in a module, valid for one build. After a game update re-export and carry the translations
// over (rt net strings-merge).
using System.Text.Json;
using Mono.Cecil;
using Mono.Cecil.Cil;

static class Program
{
    static readonly JsonSerializerOptions Json = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    static int Main(string[] args)
    {
        try
        {
            var flags = args.Where(a => a.StartsWith("--")).ToHashSet();
            var pos = args.Where(a => !a.StartsWith("--")).ToArray();
            if (pos.Length >= 2 && pos[0] == "info") return Info(pos[1]);
            if (pos.Length >= 3 && pos[0] == "strings") return Strings(pos[1], pos[2]);
            if (pos.Length >= 4 && pos[0] == "patch-strings")
                return PatchStrings(pos[1], pos[2], pos[3], flags.Contains("--partial"), flags.Contains("--force"));
            Console.Error.WriteLine("usage: netkit info <asm> | strings <asm> <out.jsonl> | patch-strings <asm> <in.jsonl> <out-asm> [--partial] [--force]");
            return 2;
        }
        catch (Exception e)
        {
            Console.Error.WriteLine("netkit: " + e.Message);
            return 1;
        }
    }

    static ModuleDefinition Load(string path, bool symbols)
    {
        var resolver = new DefaultAssemblyResolver();
        resolver.AddSearchDirectory(Path.GetDirectoryName(Path.GetFullPath(path)));
        var pdb = Path.ChangeExtension(path, ".pdb");
        var p = new ReaderParameters { AssemblyResolver = resolver, ReadSymbols = symbols && File.Exists(pdb), InMemory = true };
        return ModuleDefinition.ReadModule(path, p);
    }

    static IEnumerable<MethodDefinition> Methods(ModuleDefinition m) =>
        m.GetTypes().SelectMany(t => t.Methods).Where(md => md.HasBody);

    // Cecil's FullName has the return and parameter types, not the generic arity: M<T>(int) and M(int) would meet
    static string MethodId(MethodDefinition md)
    {
        var full = md.FullName;
        if (!md.HasGenericParameters) return full;
        int open = full.IndexOf('(');
        return full.Substring(0, open) + "`" + md.GenericParameters.Count + full.Substring(open);
    }

    static string Key(MethodDefinition md, Instruction i) => $"{MethodId(md)}@IL_{i.Offset:x4}";

    static IEnumerable<(string key, Instruction ins)> Sites(ModuleDefinition m) =>
        Methods(m).SelectMany(md => md.Body.Instructions.Where(i => i.OpCode == OpCodes.Ldstr).Select(i => (Key(md, i), i)));

    // for code that patches at run time (Harmony): the method's token and which ldstr of the method it is (0-based)
    static IEnumerable<(string key, Instruction ins, int token, int n)> SitesWithToken(ModuleDefinition m) =>
        Methods(m).SelectMany(md => md.Body.Instructions.Where(i => i.OpCode == OpCodes.Ldstr)
            .Select((i, n) => (Key(md, i), i, md.MetadataToken.ToInt32(), n)));

    static object Meta(ModuleDefinition m) => new { assembly = m.Assembly?.FullName, module = m.Name, mvid = m.Mvid.ToString() };

    static int Info(string path)
    {
        var m = Load(path, false);
        var a = m.Assembly;
        var o = new Dictionary<string, object>
        {
            ["assembly"] = a.FullName,
            ["mvid"] = m.Mvid.ToString(),
            ["runtime"] = m.RuntimeVersion,
            ["target_framework"] = a.CustomAttributes.FirstOrDefault(c => c.AttributeType.Name == "TargetFrameworkAttribute")?.ConstructorArguments[0].Value,
            ["kind"] = m.Kind.ToString(),
            ["architecture"] = m.Architecture.ToString(),
            ["attributes"] = m.Attributes.ToString(),
            ["strong_name"] = a.Name.HasPublicKey,
            ["pdb"] = File.Exists(Path.ChangeExtension(path, ".pdb")),
            ["entry_point"] = m.EntryPoint?.FullName,
            ["types"] = m.GetTypes().Count(),
            ["methods"] = Methods(m).Count(),
            ["ldstr"] = Sites(m).Count(),
            ["references"] = m.AssemblyReferences.Select(r => r.FullName).ToList(),
            ["namespaces"] = m.Types.GroupBy(t => t.Namespace).OrderByDescending(g => g.Count()).Take(20)
                .ToDictionary(g => g.Key == "" ? "(global)" : g.Key, g => g.Count()),
        };
        Console.WriteLine(JsonSerializer.Serialize(o, new JsonSerializerOptions(Json) { WriteIndented = true }));
        return 0;
    }

    static int Strings(string path, string outPath)
    {
        var m = Load(path, false);
        var sites = SitesWithToken(m).ToList();
        var dup = sites.GroupBy(s => s.key).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        if (dup.Count > 0)  // would make a translation hit several places; the key must be fixed, not the file
            throw new InvalidOperationException($"{dup.Count} keys are not unique, e.g. {dup[0]}");
        using var w = new StreamWriter(outPath, false, new System.Text.UTF8Encoding(false));
        w.WriteLine(JsonSerializer.Serialize(new { _meta = Meta(m) }, Json));
        foreach (var (key, ins, token, n) in sites)
            w.WriteLine(JsonSerializer.Serialize(new { key, token = $"0x{token:x8}", n, text = (string)ins.Operand }, Json));
        Console.WriteLine($"{sites.Count} strings -> {outPath}");
        return 0;
    }

    static int PatchStrings(string path, string inPath, string outPath, bool partial, bool force)
    {
        var tr = new Dictionary<string, (string text, string tr)>();
        string fileMvid = null;
        int lineNo = 0;
        foreach (var line in File.ReadLines(inPath))
        {
            lineNo++;
            if (string.IsNullOrWhiteSpace(line)) continue;
            var e = JsonDocument.Parse(line).RootElement;
            if (e.TryGetProperty("_meta", out var meta))
            {
                if (meta.TryGetProperty("mvid", out var mv)) fileMvid = mv.GetString();
                continue;
            }
            var t = e.TryGetProperty("tr", out var v) ? v.GetString() : null;
            if (string.IsNullOrEmpty(t)) continue;
            var k = e.GetProperty("key").GetString();
            if (tr.ContainsKey(k)) throw new InvalidOperationException($"{inPath}:{lineNo}: key given twice: {k}");
            tr[k] = (e.GetProperty("text").GetString(), t);
        }
        bool symbols = File.Exists(Path.ChangeExtension(path, ".pdb"));
        var m = Load(path, symbols);
        if (fileMvid != null && fileMvid != m.Mvid.ToString() && !force)
            throw new InvalidOperationException($"{inPath} was exported from another build (mvid {fileMvid}, this {m.Mvid}): rt net strings-merge, or --force");

        // plan: every translated key to exactly one site with the original text
        var hits = Sites(m).Where(s => tr.ContainsKey(s.key)).GroupBy(s => s.key).ToDictionary(g => g.Key, g => g.Select(s => s.ins).ToList());
        var plan = new List<(Instruction ins, string tr)>();
        int stale = 0, ambiguous = 0;
        foreach (var (k, ins) in hits)
        {
            if (ins.Count > 1) { Console.Error.WriteLine($"ambiguous ({ins.Count} sites): {k}"); ambiguous++; continue; }
            if ((string)ins[0].Operand != tr[k].text) { Console.Error.WriteLine($"stale (text differs): {k}"); stale++; continue; }
            plan.Add((ins[0], tr[k].tr));
        }
        var missing = tr.Keys.Where(k => !hits.ContainsKey(k)).ToList();
        foreach (var k in missing.Take(20)) Console.Error.WriteLine($"missing key: {k}");
        if (missing.Count > 20) Console.Error.WriteLine($"... {missing.Count - 20} more missing");
        int bad = stale + ambiguous + missing.Count;
        string counts = $"replace {plan.Count}, stale {stale}, ambiguous {ambiguous}, missing {missing.Count}";
        if (bad > 0 && !partial)
        {
            Console.WriteLine($"{counts}; nothing written (--partial: write the good ones anyway)");
            return 3;
        }
        foreach (var (ins, t) in plan) ins.Operand = t;

        // write next to the target (same volume), then publish the module and its PDB together
        var full = Path.GetFullPath(outPath);
        var tmpDir = Path.Combine(Path.GetDirectoryName(full), ".netkit-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(tmpDir);
        bool keepTmp = false;
        try
        {
            var tmp = Path.Combine(tmpDir, Path.GetFileName(full));
            m.Write(tmp, new WriterParameters { WriteSymbols = symbols });
            var files = new List<(string src, string dst)> { (tmp, full) };
            var pdb = Path.ChangeExtension(tmp, ".pdb");
            if (File.Exists(pdb)) files.Add((pdb, Path.ChangeExtension(full, ".pdb")));
            Publish(files, tmpDir);
        }
        catch (UndoFailedException)
        {
            keepTmp = true;  // holds the originals the message names
            throw;
        }
        finally
        {
            if (!keepTmp) Directory.Delete(tmpDir, true);
        }
        Console.WriteLine($"{counts}; written {outPath}" + (symbols ? " (+pdb)" : "") + (bad > 0 ? " (partial)" : ""));
        return bad > 0 ? 3 : 0;
    }

    // All files or none: 1) the existing targets are renamed into tmpDir (a locked one stops it here, before any
    // target changes), 2) the new files are moved in. A failure in either step undoes what was done and throws.
    // When the undo itself fails: UndoFailedException naming what is where (the caller keeps tmpDir).
    static void Publish(List<(string src, string dst)> files, string tmpDir)
    {
        var backups = new List<(string bak, string dst)>();
        var placed = new List<string>();
        try
        {
            foreach (var (_, dst) in files)
                if (File.Exists(dst))
                {
                    var bak = Path.Combine(tmpDir, "backup-" + Path.GetFileName(dst));
                    File.Move(dst, bak);
                    backups.Add((bak, dst));
                }
            foreach (var (src, dst) in files)
            {
                File.Move(src, dst);
                placed.Add(dst);
            }
        }
        catch (Exception e)
        {
            var lost = new List<string>();
            foreach (var dst in placed)
                try { File.Delete(dst); } catch { lost.Add(dst + " (new, not removed)"); }
            foreach (var (bak, dst) in backups)
                try { File.Move(bak, dst, true); } catch { lost.Add($"{dst} (original kept as {bak})"); }
            if (lost.Count == 0)
                throw new IOException($"publishing failed, nothing changed: {e.Message}", e);
            throw new UndoFailedException($"publishing failed ({e.Message}) and the undo too - fix by hand: " + string.Join("; ", lost), e);
        }
    }
}

class UndoFailedException : IOException
{
    public UndoFailedException(string message, Exception inner) : base(message, inner) { }
}
