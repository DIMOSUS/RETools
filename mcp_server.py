"""RETools MCP server (stdio, JSON-RPC 2.0, stdlib only): the rt.py bridge as agent tools.

Register in a Claude Code project (.mcp.json next to the project's CLAUDE.md):
  {"mcpServers": {"retools": {"command": "<RETools>/.venv/Scripts/python.exe",
                              "args": ["-X", "utf8", "<RETools>/mcp_server.py"],
                              "env": {"RT_PROJECT": "<default project>"}}}}
Every tool takes an optional "project"; without it RT_PROJECT, then RETools/.current.
The bridge starts by itself on the first call (seconds for an analysed project).
"""
import json
import re
import sys
import traceback

import rt

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")  # newest first; nothing here depends on the differences

A = {"type": "string", "description": "address (0x401000), symbol, or Class::name"}
P = {"type": "string", "description": "RETools project (default: RT_PROJECT / rt use)"}


def tool(name, desc, props=None, required=(), op=None, fmt=None, map_args=None):
    props = dict(props or {})
    props["project"] = P
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": props, "required": list(required)},
            "_op": op or name.removeprefix("re_"), "_fmt": fmt, "_map": map_args}


TOOLS = [
    tool("re_icalls", "Inspect indirect calls and object origins. Known typed COM interfaces or explicit iface plus a matching vtable/this relationship use method arity from Ghidra types or SDK tables. A vtable shape alone is not COM proof. Otherwise use bounded incoming-path PUSH analysis; differing/incomplete paths remain ambiguous. convention and per-call argc are manual assertions. Returns {items,truncated,next}; pass next as start. Read-only; CLI --summary groups functions, --apply --verify checks before saving.",
         {"at": A, "regex": {"type": "string"}, "start": A, "limit": {"type": "integer", "minimum": 1},
          "iface": {"type": "string", "description": "COM interface; requires a matched vtable/this relationship"},
          "argc": {"type": "integer", "minimum": 0, "description": "manual stack word count at one exact call address"},
          "convention": {"type": "string", "enum": ["__stdcall", "__cdecl"]}}, op="icalls"),
    tool("re_callsig", "Inspect or set Ghidra Override Signature at an indirect CALL instruction (x86 32-bit). prototype must explicitly use __stdcall or __cdecl, including COM's this as a stack parameter. Changes only this call site, not the callee or containing function. Saved and journaled in _callsites.csv; replayed by rt apply. Existing different overrides require replace=true; clear=true removes one (journaled). Omit prototype/clear to inspect. verify=true rejects/rolls back a change before save/journal if decompilation fails or metrics worsen; inspect rolled_back and verification. Not covered by re_undo.",
         {"at": A, "prototype": {"type": "string"}, "replace": {"type": "boolean"}, "clear": {"type": "boolean"},
          "verify": {"type": "boolean", "description": "decompile before/after; rollback before save/journal if metrics worsen"},
          "timeout": {"type": "integer", "minimum": 1}},
         ["at"], op="callsig"),
    tool("re_projects", "List RETools projects (Ghidra databases) and whether their bridge runs.", op="__projects"),
    tool("re_info", "Program summary: format, language, image base, memory blocks, counts.", op="info"),
    tool("re_decomp", "Decompile the function containing an address (Ghidra pseudo-C with the project's names and types).",
         {"at": A, "timeout": {"type": "integer", "minimum": 1, "description": "decompiler limit, s (default 60)"}}, ["at"], op="decomp", fmt="decomp"),
    tool("re_dis", "Disassemble: the whole function containing 'at', or 'count' instructions from 'at'.",
         {"at": A, "count": {"type": "integer", "minimum": 0, "description": "0 or absent: the whole function"}}, ["at"], op="dis", fmt="dis"),
    tool("re_resolve", "What is at an address: containing function + offset, symbol, signature, code unit, comments.",
         {"at": A}, ["at"], op="resolve"),
    tool("re_data", "Defined data at an address: type, start, value (plus what re_resolve gives).", {"at": A}, ["at"], op="data"),
    tool("re_xrefs", "References to an address (dir=to), from the instruction at it (from), or out of its whole function (from_function). -> {items, truncated}.",
         {"at": A, "dir": {"type": "string", "enum": ["to", "from", "from_function"]}, "limit": {"type": "integer", "minimum": 1}},
         ["at"], op="xrefs"),
    tool("re_callers", "Functions calling the function at 'at', and the call sites.", {"at": A}, ["at"], op="callers"),
    tool("re_callees", "Functions called by the function at 'at'.", {"at": A}, ["at"], op="callees"),
    tool("re_functions", "Functions whose name matches a regex (case-insensitive); named=true skips FUN_ defaults. -> {items, truncated: more than limit}.",
         {"regex": {"type": "string"}, "named": {"type": "boolean"}, "limit": {"type": "integer", "minimum": 1}}, op="functions"),
    tool("re_names", "Non-default symbols (functions, labels) matching a regex; user=true only names set by people/agents. -> {items, truncated}.",
         {"regex": {"type": "string"}, "user": {"type": "boolean"}, "limit": {"type": "integer", "minimum": 1}}, op="names"),
    tool("re_strings", "Defined strings matching a regex, with up to 20 referencing sites (function names) each (refs_truncated: more). -> {items, truncated}.",
         {"regex": {"type": "string"}, "limit": {"type": "integer", "minimum": 1}, "refs": {"type": "boolean"}}, op="strings"),
    tool("re_bytes", "Raw bytes at an address (hex).", {"at": A, "len": {"type": "integer", "minimum": 1}}, ["at"], op="bytes"),
    tool("re_search", "Search memory for a byte pattern like '8B 4C 24 ?? E8' (?? = any byte). -> {items, truncated}.",
         {"pattern": {"type": "string"}, "from": A, "limit": {"type": "integer", "minimum": 1}}, ["pattern"], op="search"),
    tool("re_type", "Layout of a data type (program first, then Ghidra's Windows/C archives).",
         {"name": {"type": "string"}}, ["name"], op="type"),
    tool("re_summary", "A function without its C (cheap; start here): signature, plate comment, callers, callees, strings, the globals it reads (R) / writes (W), notes on it. 'truncated' says when the list was cut.",
         {"at": A, "limit": {"type": "integer", "minimum": 1}}, ["at"], op="__summary"),
    tool("re_insn", "Instructions whose text (as re_dis shows it, e.g. 'CMP .*,0x20$', 'FCOMP') matches a regex - in the function containing 'at', or the whole program.",
         {"regex": {"type": "string"}, "at": A, "limit": {"type": "integer", "minimum": 1}}, ["regex"], op="insn"),
    tool("re_find", "Search the findings already recorded: comments (all kinds), non-default signatures, structure fields and their comments.",
         {"regex": {"type": "string"}, "limit": {"type": "integer", "minimum": 1}}, ["regex"], op="find"),
    tool("re_notes", "Notes on why names were given (status hypothesis/verified/question, evidence addresses), matching a regex.",
         {"regex": {"type": "string"}}, op="__notes"),
    tool("re_health", "The bridge's state: Ghidra/Java/RETools versions, the program's identity (sha256), journal, undo history, notes.",
         op="__health"),
    tool("re_header", "Write a C/C++ header of the base to 'out' (a file path): the types (Ghidra's C writer) and the named functions as `Name_addr` + `using Name_fn = ret (conv *)(args)`. types/funcs: regexes; funcs \"\" - no functions; archives: also the Windows/C archive types (else #include <windows.h>). globals (a regex, default every one; empty: none): the named globals as typed references. adapters (default true): for functions with register arguments, x86 inline-asm adapters - Name_call(args) calls one from C++, RT_HOOK_Name(impl) defines a thunk the game can call instead.",
         {"out": {"type": "string"}, "types": {"type": "string"}, "funcs": {"type": "string"}, "archives": {"type": "boolean"},
          "globals": {"type": "string"}, "adapters": {"type": "boolean"}},
         ["out"], op="__header"),
    tool("re_progress", "Progress of a rewrite: functions marked todo/rewritten/verified/skip (by rt mark or RT: tags in code), counts, % done, and doubts: 'verified by' a coverage run that never entered the function. scan: a source folder to read RT: tags from first.",
         {"status": {"type": "string", "enum": ["todo", "rewritten", "verified", "skip"]}, "regex": {"type": "string"},
          "scan": {"type": "string"}}, op="__progress"),
    tool("re_mark", "Mark a function's rewrite: todo|rewritten|verified|skip, where (file:line), by (the runs/replays that checked it, comma-separated), note.",
         {"at": A, "status": {"type": "string", "enum": ["todo", "rewritten", "verified", "skip"]}, "where": {"type": "string"},
          "by": {"type": "string"}, "note": {"type": "string"}}, ["at", "status"], op="__mark"),
    tool("re_coverage", "Runtime coverage: action 'of' (at) - the runs that entered a function; 'stats' - functions entered per run; 'list' - the runs imported; 'import' (run, file, format auto|text|drcov, module) - a list of addresses or a DynamoRIO drcov log.",
         {"action": {"type": "string", "enum": ["of", "stats", "list", "import"]}, "at": A, "run": {"type": "string"},
          "file": {"type": "string"}, "format": {"type": "string", "enum": ["auto", "text", "drcov"]}, "module": {"type": "string"}},
         ["action"], op="__coverage"),
    tool("re_abi", "The calling convention a function's code shows: input registers (liveness over its blocks, its callees' inputs included; callers_set: how many callers write each just before the call; callee-saved ones no caller sets go to doubtful_registers), stack slots read, the stack purge (RET N), whether callers read EAX after the call - and a prototype built from that ('suggested', IDA __usercall notation where needed, re_signature takes it) with a confidence. For a function whose signature someone set: 'conflicts' where the code contradicts it (the stack its RETs remove, registers read on entry) and 'merged', the code's placement with the signature's names and types where they still fit. 'at': one function; else a page of functions in address order (regex, unsigned: only unset signatures, signed: only set ones, start: the 'next' of the previous page). -> one result or {items, truncated, next}.",
         {"at": A, "regex": {"type": "string"}, "unsigned": {"type": "boolean"}, "signed": {"type": "boolean"}, "start": A,
          "limit": {"type": "integer", "minimum": 1}, "timeout": {"type": "integer", "minimum": 1}}, op="abi"),
    tool("re_deps", "How the subsystems (namespaces, their first 'depth' parts) depend on each other: without ns every group with its size, calls in and out to other groups, main partners, globals used and shared; with ns that group's boundary - entries other groups call (by calls, from whom), the outside functions it calls, the globals it shares and with whom. For choosing what to rewrite first in a hybrid.",
         {"ns": {"type": "string"}, "depth": {"type": "integer", "minimum": 1}, "limit": {"type": "integer", "minimum": 1}}, op="deps"),
    tool("re_cases", "The cases of the table switches in a function (at: the function, or one switch's JMP): value, target, whether the target is inside the function, the functions the case calls first, and with 'names' (a table of string pointers, entry value+base) each case's name - e.g. a script dispatcher's command names. Uses the decompiler's switches, else the JMP's own table (table/count/index override; count_guessed when there is no bound check). apply=true: labels prefix::case_<name> on the targets and jump references that take targets outside the function into it (journaled, replayed by rt apply).",
         {"at": A, "names": A, "base": {"type": "integer"}, "table": A, "count": {"type": "integer", "minimum": 1},
          "index": A, "apply": {"type": "boolean"}, "prefix": {"type": "string"}}, ["at"], op="cases"),
    tool("re_gaps", "Executable ranges outside every function body: instructions, defined data, undefined bytes, padding (CC/90/00) in each, 'entry' (the first non-padding address, where re_mkfunc would go), references to the start; 'total' sums the whole program. code=true: only ranges with instructions or non-padding undefined bytes; min: ranges of at least N bytes. -> {items, truncated, total}.",
         {"min": {"type": "integer", "minimum": 1}, "code": {"type": "boolean"}, "limit": {"type": "integer", "minimum": 1}},
         op="gaps"),
    tool("re_vtable", "Slots of a vftable (or any code-pointer table): slot, offset, target, function name. Stops at the next table.",
         {"at": A, "limit": {"type": "integer", "minimum": 1}}, ["at"], op="vtable"),
    tool("re_read", "Typed memory values: u8 i8 u16 i16 u32 i32 u64 f32 f64 ptr (with names) str; count values in a row.",
         {"at": A, "type": {"type": "string", "enum": ["u8", "i8", "u16", "i16", "u32", "i32", "u64", "f32", "f64", "ptr", "str"]},
          "count": {"type": "integer", "minimum": 1}}, ["at"], op="read"),
    # writes: saved to the Ghidra project at once, names also appended to the project's journal CSV
    tool("re_rename", "Name a function or label (Class::name creates namespaces). kind: auto|func|label; func creates the function if missing. Optional comment: a function's goes to its plate comment, a label's to the pre-comment. dry=true: only what would change. Saved, journaled, undoable (re_undo).",
         {"at": A, "name": {"type": "string"}, "kind": {"type": "string", "enum": ["auto", "func", "label"]},
          "comment": {"type": "string"}, "dry": {"type": "boolean"}}, ["at", "name"], op="rename"),
    tool("re_comment", "Set a comment; append=true adds a line; dry=true: only what would change. Saved, undoable (re_undo).",
         {"at": A, "text": {"type": "string"}, "type": {"type": "string", "enum": ["pre", "eol", "post", "plate", "repeatable"]},
          "append": {"type": "boolean"}, "dry": {"type": "boolean"}}, ["at", "text"], op="comment"),
    tool("re_undo", "Take back the newest rename/comment request (or 'id'): only if the base still holds what it wrote and the journal the lines it wrote; those lines removed. force=true: undo the base even if the journal lacks them (the journal left as it is). list=true: the requests that can be undone. Signatures/types/structs are not undone.",
         {"id": {"type": "string"}, "list": {"type": "boolean"}, "force": {"type": "boolean"}}, op="undo"),
    tool("re_note", "Record why a name was given: status hypothesis|verified|question, the reasoning, evidence addresses (comma-separated). Shown by re_summary.",
         {"at": A, "status": {"type": "string", "enum": ["hypothesis", "verified", "question"]}, "text": {"type": "string"},
          "evidence": {"type": "string"}}, ["at", "status", "text"], op="__note"),
    tool("re_signature", "Apply a C prototype to the function at 'at', e.g. 'int __thiscall f(Foo *this, float dt)'. Register arguments in IDA notation: 'int __usercall f@<eax>(int a@<ecx>, char b@<dl>, Foo *p)' (the rest go on the stack; the analysed stack purge is kept). The function keeps its name; unknown types are taken from the Windows/C archives, a pointer to a type nobody has gets an empty placeholder structure.",
         {"at": A, "prototype": {"type": "string"}}, ["at", "prototype"], op="signature"),
    tool("re_settype", "Define data at an address with a type: 'float[4]', 'Foo *', 'DWORD'.",
         {"at": A, "type": {"type": "string"}}, ["at", "type"], op="settype"),
    tool("re_declare", "Add C declarations (struct/union/enum/typedef) to the program's types; Windows/C types may be used.",
         {"c": {"type": "string"}}, ["c"], op="declare"),
    tool("re_field", "Add or replace one field of a structure (created with 'size' bytes if missing, grown to fit) - decompiled code then shows the field names wherever the struct type is applied. Saved; the struct is journaled as C.",
         {"struct": {"type": "string"}, "offset": {"type": "integer", "minimum": 0}, "type": {"type": "string"},
          "name": {"type": "string"}, "comment": {"type": "string"}, "size": {"type": "integer", "minimum": 1}},
         ["struct", "offset", "type", "name"], op="field"),
    tool("re_mkfunc", "Disassemble and create a function at an address (optionally named).",
         {"at": A, "name": {"type": "string"}}, ["at"], op="mkfunc"),
    tool("re_merge", "A function that is really a piece of another one (a split-off tail, a switch case reached by a jump): remove it and recompute the parent's body from its flow (parent). data=true instead: remove it and clear its bytes (data that was disassembled). Saved and journaled (rt apply replays it); not undoable.",
         {"at": A, "parent": A, "data": {"type": "boolean"}}, ["at"], op="merge"),
]
# MCP hints: what a tool does to the base (a client may ask before the destructive ones). Not listed = reads only.
# (destructive: overwrites what was there; idempotent: the same call twice = once)
WRITES = {
    "re_callsig": (True, True),
    "re_rename": (True, True), "re_comment": (True, False), "re_undo": (True, False), "re_signature": (True, True),
    "re_settype": (True, True), "re_field": (True, True), "re_declare": (True, True), "re_mkfunc": (True, True),
    "re_merge": (True, True), "re_cases": (True, True), "re_note": (False, False), "re_mark": (True, True), "re_header": (True, True), "re_coverage": (True, True),
    "re_progress": (True, True),  # scan records the RT: tags it finds, over the marks there were
}
for _t in TOOLS:
    _w = WRITES.get(_t["name"])
    _t["annotations"] = ({"readOnlyHint": True, "openWorldHint": False} if _w is None else
                         {"readOnlyHint": False, "destructiveHint": _w[0], "idempotentHint": _w[1], "openWorldHint": False})
BY_NAME = {t["name"]: t for t in TOOLS}

_bridges = {}


def bridge(project):
    name = rt.default_project(project)
    b = _bridges.get(name)
    if b:
        try:
            b.call("ping")
            if not rt._serves_other(rt.load_project(name), b.state):  # rt.json may name another database now
                return b
        except (OSError, rt.RtError, ValueError):
            pass
        b.close()
        _bridges.pop(name, None)
    b = rt.connect(name, quiet=True)
    _bridges[name] = b
    return b


def render(t, res):
    if t["_fmt"] == "decomp":
        warn = f"// WARNING: {res['warning']}\n" if res.get("warning") else ""
        return f"// {res['name']} @ {res['entry']} ({res['size']} bytes)\n{warn}{res['c'].rstrip()}"
    if t["_fmt"] == "dis":
        return res["text"].rstrip()
    return json.dumps(res, indent=1, ensure_ascii=False)


class BadRequest(Exception):
    """-32600: the envelope is wrong"""


class UnknownMethod(Exception):
    """-32601"""


class BadParams(Exception):
    """-32602: params or tool arguments are wrong"""


JSON_TYPES = {"string": (str,), "integer": (int,), "boolean": (bool,), "object": (dict,)}


def check_args(t, args):
    """The tool's inputSchema enforced here too: clients do not always validate."""
    schema = t["inputSchema"]
    props = schema["properties"]
    unknown = sorted(set(args) - set(props))
    if unknown:
        raise BadParams(f"{t['name']}: unknown argument(s) {', '.join(unknown)}")
    missing = [k for k in schema.get("required", []) if k not in args]
    if missing:
        raise BadParams(f"{t['name']}: missing {', '.join(missing)}")
    for k, v in args.items():
        spec = props[k]
        want = JSON_TYPES[spec["type"]]
        ok = isinstance(v, want) and not (spec["type"] == "integer" and isinstance(v, bool))
        if not ok:
            raise BadParams(f"{t['name']}: '{k}' must be {spec['type']}")
        if "enum" in spec and v not in spec["enum"]:
            raise BadParams(f"{t['name']}: '{k}' must be one of {', '.join(spec['enum'])}")
        if "minimum" in spec and v < spec["minimum"]:
            raise BadParams(f"{t['name']}: '{k}' must be >= {spec['minimum']}")


def call_tool(name, args):
    t = BY_NAME.get(name)
    if not t:
        raise BadParams(f"unknown tool {name}")
    args = dict(args)
    check_args(t, args)
    if name == "re_coverage":  # what each action needs (the schema cannot say "required when")
        need = {"import": ("run", "file"), "of": ("at",)}.get(args.get("action"), ())
        missing = [k for k in need if k not in args]
        if missing:
            raise BadParams(f"re_coverage {args['action']}: needs {', '.join(missing)}")
    project = args.pop("project", None)
    if t["_op"] == "__projects":
        rows = []
        for p in sorted(rt.PROJECTS.glob("*/rt.json")):
            cfg = rt.load_project(p.parent.name)
            up = rt.try_connect(cfg, check=False)
            if up:
                up.close()
            rows.append({"project": cfg["name"], "program": cfg["program"], "running": bool(up),
                         "ghidra": cfg["ghidra_dir"], "journal": cfg.get("journal")})
        return json.dumps(rows, indent=1, ensure_ascii=False)
    op = t["_op"]
    if op.startswith("__"):  # done here with the bridge's help: notes (the project's notes.jsonl), health, summary + notes
        cfg = rt.load_project(rt.default_project(project))
        b = bridge(project)
        if op == "__summary":
            res = rt.summary_plus(cfg, b, **args)
        elif op == "__header":
            out = rt.Path(args.pop("out"))
            res = b.call("export_c", types=args.get("types", ".*"), functions=args.get("funcs", ".*"),
                         archives=args.get("archives") or None, globals=args.get("globals", ".*"),
                         adapters=args.get("adapters", True))
            out.write_text(res.pop("c"), encoding="utf-8", newline="\n")
            for k in ("function_abi", "vtable_slots"):  # the renderers' data (rt_header03), not the tool's answer
                res.pop(k, None)
            res["written"] = str(out.resolve())
        elif op == "__progress":
            scan = {}
            if args.get("scan"):
                found, bad = rt.scan_progress(cfg, b, args["scan"])
                scan = {"tags_read": found, "tag_problems": bad}
            res = {**scan, **rt.progress_report(cfg, b, args.get("status"), args.get("regex"))}
        elif op == "__mark":
            res = rt.mark(cfg, b, args["at"], args["status"], args.get("where"), args.get("by"), args.get("note"))
        elif op == "__coverage":
            act = args["action"]
            if act == "import":
                res = rt.coverage_import(cfg, b, args["run"], args["file"], args.get("format", "auto"), args.get("module"))
            elif act == "of":
                r = b.call("resolve", at=args["at"])
                entry = r.get("function", {}).get("entry")
                res = {"function": r.get("function"), "runs": rt.coverage_of(cfg, entry) if entry else []}
            elif act == "stats":
                runs = rt.coverage_runs(cfg)
                total = sum(1 for f in b.call("funclist") if f[4] != "t")
                res = {"functions": total, "runs": {k: len(v) for k, v in runs.items()},
                       "entered_by_any": len(set().union(*runs.values())) if runs else 0}
            else:
                res = sorted(rt.coverage_runs(cfg))
        elif op == "__note":
            res = rt.add_note(cfg, b, args["at"], args["status"], args["text"], args.get("evidence"))
        elif op == "__notes":
            rx = re.compile(args.get("regex", ""), re.I)
            res = [n for n in rt.read_notes(cfg) if rx.search(json.dumps(n, ensure_ascii=False))]
        else:
            res = rt.health(cfg, b)
        return json.dumps(res, indent=1, ensure_ascii=False)
    return render(t, bridge(project).call(op, **args))


def send(msg):
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle(req):
    """-> result; raises BadParams / LookupError (unknown method)."""
    method = req["method"]
    params = req.get("params", {})
    if not isinstance(params, dict):
        raise BadParams("params must be an object")
    if method == "initialize":
        asked = params.get("protocolVersion")
        return {"protocolVersion": asked if asked in PROTOCOLS else PROTOCOLS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "retools", "version": "1.0"},
                "instructions": f"Ghidra databases served live (RETools, {rt.ROOT.as_posix()}/README.md). "
                                "Read with re_decomp/re_dis/re_xrefs/re_callers/re_strings; record findings with "
                                "re_rename/re_comment/re_signature - they are saved to the project at once."}
    if method == "tools/list":
        return {"tools": [{k: v for k, v in t.items() if not k.startswith("_")} for t in TOOLS]}
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(args, dict):  # the raw value: [] is not an object
            raise BadParams("tools/call: name must be a string and arguments an object")
        try:
            text = call_tool(name, args)
            return {"content": [{"type": "text", "text": text}]}
        except BadParams:
            raise
        except Exception as e:  # tool errors go back to the agent, not as protocol errors
            msg = str(e) if isinstance(e, rt.RtError) else traceback.format_exc(limit=3)
            return {"content": [{"type": "text", "text": msg}], "isError": True}
    if method == "ping":
        return {}
    if method.startswith("notifications/"):
        return None
    raise UnknownMethod(method)


def envelope(req):
    """-> (is_request, id); raises BadRequest. A request has an "id" (string or integer, not bool);
    without one it is a notification, which never gets a response."""
    if not isinstance(req, dict):
        raise BadRequest("not an object")
    if req.get("jsonrpc") != "2.0":
        raise BadRequest('"jsonrpc" must be "2.0"')
    if not isinstance(req.get("method"), str):
        raise BadRequest('"method" must be a string')
    if "id" not in req:
        return False, None
    mid = req["id"]
    if isinstance(mid, bool) or not isinstance(mid, (str, int)):
        raise BadRequest('"id" must be a string or an integer')
    return True, mid


def main():
    # MCP speaks UTF-8; the Windows default (cp1251 here) would garble every Cyrillic name and comment
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            continue
        try:
            is_request, mid = envelope(req)
        except BadRequest as e:
            # the id of a broken envelope cannot be trusted: JSON-RPC answers these with id null
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": f"invalid request: {e}"}})
            continue
        try:
            res = handle(req)
            if is_request:
                send({"jsonrpc": "2.0", "id": mid, "result": res})
        except Exception as e:
            if not is_request:
                continue  # notifications get no response, not even an error
            code, msg = ((-32602, str(e)) if isinstance(e, BadParams) else
                         (-32601, f"method not found: {e}") if isinstance(e, UnknownMethod) else (-32603, str(e)))
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": msg}})


if __name__ == "__main__":
    main()
