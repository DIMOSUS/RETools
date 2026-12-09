"""RenderDoc MCP server (stdio, JSON-RPC 2.0, stdlib only): RenderDoc captures (.rdc) as agent tools - the action
tree with markers, the pipeline state at an event, buffers read by named struct layouts from a C++ header,
textures saved to PNG, two draws compared field by field.

RenderDoc's Python module lives inside qrenderdoc.exe (no renderdoc.pyd ships for an outside Python), so each open
capture is a worker process `qrenderdoc.exe --python rd_worker.py` that connects back to this server over
127.0.0.1 with a token and serves JSON lines (rd_worker.py). It never shows its UI; closing the capture or this
server ends it.

Register (Claude Code): claude mcp add renderdoc -- <RETools>/.venv/Scripts/python.exe -X utf8 <RETools>/rd_mcp.py
Environment: RENDERDOC_DIR (default: C:/Program Files/RenderDoc), RD_LAYOUTS (a default header for layout=...),
RD_TIMEOUT (one request's limit, s; default 600).
"""
import base64
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import traceback
from pathlib import Path

import rd_layouts
from mcp_server import BadParams, BadRequest, UnknownMethod, check_args, envelope, send

ROOT = Path(__file__).resolve().parent
PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
try:
    TIMEOUT = float(os.environ.get("RD_TIMEOUT") or 600)
except ValueError:
    TIMEOUT = 600.0
HEXDUMP_MAX, LAYOUT_MAX = 64 << 10, 4 << 20  # bytes rd_buffer reads at most: as a dump, as records


def kill_on_close_job():
    """A Windows job that ends its processes when this server's handle to it closes - when the server ends in
    any way, a hard kill too - so no replay process outlives it, even one stuck in a replay call."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", ctypes.c_uint64 * 6),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    job = k32.CreateJobObjectW(None, None)
    info = Extended()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not job or not k32.SetInformationJobObject(wintypes.HANDLE(job), 9, ctypes.byref(info), ctypes.sizeof(info)):
        return None
    return k32, job


JOB = None


def into_job(proc):
    global JOB
    if JOB is None:
        JOB = kill_on_close_job() or False
    if JOB:
        import ctypes
        from ctypes import wintypes
        k32, job = JOB
        if not k32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(int(proc._handle))):
            # without it a replay stuck in a call outlives a hard-killed server; say so rather than hide it
            print(f"rd_mcp: AssignProcessToJobObject failed ({ctypes.get_last_error()}); worker {proc.pid} is not "
                  "ended with the server", file=sys.stderr)


def renderdoc_dir():
    d = Path(os.environ.get("RENDERDOC_DIR") or r"C:\Program Files\RenderDoc")
    if not (d / "qrenderdoc.exe").is_file():
        raise RuntimeError(f"qrenderdoc.exe not found in {d} (install RenderDoc or set RENDERDOC_DIR)")
    return d


class Worker:
    """One qrenderdoc.exe holding one capture's replay. Every failure of the channel (a timeout, the process gone)
    kills it: its state is unknown then, and a late answer must not be taken for the next request's."""

    def __init__(self, path):
        self.path = str(Path(path).resolve())
        self.proc = self.sock = self.f = None
        self.actions = None
        token = secrets.token_hex(24)
        srv = socket.socket()
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(1)
            env = dict(os.environ, RD_MCP_PORT=str(srv.getsockname()[1]), RD_MCP_TOKEN=token)
            rdir = renderdoc_dir()
            self.proc = subprocess.Popen([str(rdir / "qrenderdoc.exe"), "--python", str(ROOT / "rd_worker.py")],
                                         cwd=str(rdir), env=env, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            into_job(self.proc)
            waited = 0
            while True:
                try:
                    self.sock, _ = srv.accept()
                except socket.timeout:
                    waited += 1
                    if self.proc.poll() is not None:
                        raise RuntimeError(f"qrenderdoc.exe ended (exit code {self.proc.returncode}) before it "
                                           "connected: rd_worker.py did not run in it")
                    if waited >= 60:
                        raise RuntimeError("qrenderdoc.exe did not connect back in 60 s")
                    continue
                self.sock.settimeout(30)
                self.f = self.sock.makefile("rwb")
                try:
                    hello = self._read()
                except (OSError, ValueError, RuntimeError):
                    hello = None
                if isinstance(hello, dict) and hello.get("token") == token:
                    break
                self._drop_conn()  # someone else on the port: not our worker
            self.sock.settimeout(TIMEOUT)
            self.info = {"renderdoc": hello.get("version"), "pid": hello.get("pid")}
            self.info.update(self.call("open", path=self.path))
        except BaseException:
            self.kill()
            raise
        finally:
            srv.close()

    def _read(self):
        line = self.f.readline()
        if not line:
            raise RuntimeError("the RenderDoc worker closed the connection (crashed?)")
        return json.loads(line.decode("utf-8"))

    def _drop_conn(self):
        for x in (self.f, self.sock):
            try:
                x and x.close()
            except OSError:
                pass
        self.f = self.sock = None

    def call(self, op, **args):
        if not self.f:
            raise RuntimeError("the RenderDoc worker of this capture is gone; rd_open it again")
        try:
            self.f.write(json.dumps({"op": op, "args": args}).encode("utf-8") + b"\n")
            self.f.flush()
            r = self._read()
        except (OSError, ValueError, RuntimeError) as e:
            self.kill()
            raise RuntimeError(f"RenderDoc worker failed during {op}: {e}; the capture is closed") from None
        if not r.get("ok"):
            raise RuntimeError(r.get("error", "worker error"))
        return r["result"]

    def close(self):
        if self.f:
            try:
                self.sock.settimeout(30)
                self.f.write(b'{"op": "close"}\n')
                self.f.flush()
                self._read()
            except (OSError, ValueError, RuntimeError):
                pass
        self.kill()

    def kill(self):
        self._drop_conn()
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(10)


CAPS = {}  # name -> Worker


def prune():
    for n in [n for n, w in CAPS.items() if not w.f]:  # a worker that died: its name free for rd_open again
        CAPS.pop(n).kill()


def cap(name, event=None):
    """The open capture `name` (the only one when None); `event`, when given, checked against its events."""
    prune()
    w = _cap(name)
    if event is not None and event > w.last_eid:
        raise RuntimeError(f"no event {event} in {w.path}: its last is {w.last_eid}")
    return w


def _cap(name):
    if name is None:
        if len(CAPS) != 1:
            raise RuntimeError("which capture? open: " + (", ".join(CAPS) or "none (rd_open first)"))
        return next(iter(CAPS.values()))
    if name not in CAPS:
        raise RuntimeError(f"no capture {name!r} open; open: {', '.join(CAPS) or 'none'}")
    return CAPS[name]


def actions(w):
    if w.actions is None:
        w.actions = w.call("actions")
        w.last_eid = max((a["eid"] for a in w.actions), default=0)
    return w.actions


# --- tools ---

C = {"type": "string", "description": "capture name from rd_open (may be left out when one capture is open)"}
E = {"type": "integer", "minimum": 0, "description": "event id (eid in rd_draws)"}
HDR = {"type": "string", "description": "C/C++ header with the struct layouts (default: RD_LAYOUTS)"}
RES = {"type": "string", "description": "resource: its id, or name@id as rd_state/rd_resources print it"}
REG = {"type": "boolean", "description": "also the compiler temporaries (DXIL SSA values _17, __typed_descriptor_51) in final"}


def tool(name, desc, props=None, required=()):
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": dict(props or {}), "required": list(required)}}


TOOLS = [
    tool("rd_open", "Open a RenderDoc capture (.rdc) for replay (seconds to a minute for a big one). Each open capture is its own replay process; open two to compare them with rd_diff.",
         {"path": {"type": "string"}, "name": {"type": "string", "description": "a name for it (default: the file's stem)"}},
         ["path"]),
    tool("rd_close", "Close a capture (its replay process ends); all=true closes every one.",
         {"capture": C, "all": {"type": "boolean"}}),
    tool("rd_captures", "The open captures: name, file, driver, RenderDoc version."),
    tool("rd_draws", "The action tree as lines: eid, depth-indented name, marker path, draw/dispatch/mesh arguments, outputs. filter: a regex on the name and the marker path; kind: what to list.",
         {"capture": C, "filter": {"type": "string"},
          "kind": {"type": "string", "enum": ["all", "draws", "dispatches", "work", "markers", "copies", "clears"],
                   "description": "draws (draws + mesh dispatches), dispatches, work (both), markers, ... (default all)"},
          "from_eid": E, "to_eid": E, "limit": {"type": "integer", "minimum": 1, "description": "default 500"}}),
    tool("rd_state", "Pipeline state at an event: shaders (entry, cbuffers), the descriptors the shaders use with their resources (bindless heap entries included), root signature (tables with heap ranges, root constants/descriptors), descriptor heaps, input assembly, render/depth targets, blend, depth/stencil, raster, viewport. section: one top-level key only.",
         {"capture": C, "event": E, "section": {"type": "string"}}, ["event"]),
    tool("rd_resources", "Resources of the capture (id, name, type, buffer size / texture size and format) whose name matches a regex.",
         {"capture": C, "filter": {"type": "string"}, "type": {"type": "string", "description": "Buffer, Texture, ... (exact)"},
          "limit": {"type": "integer", "minimum": 1, "description": "default 200"}}),
    tool("rd_buffer", "Bytes of a buffer: of a resource as it is after `event` (default: the frame's end), or of the constant buffer bound at an event (event + stage + cbuffer index; D3D12 root constants too). layout: a struct of the header - the record(s) as named fields (count records from offset); without it a hex dump with u32/float columns. At most 64 KiB as a dump, 4 MiB with a layout (limited_to says so).",
         {"capture": C, "resource": RES, "event": E,
          "stage": {"type": "string", "enum": ["vs", "hs", "ds", "gs", "ps", "cs", "as", "ms"]},
          "cbuffer": {"type": "integer", "minimum": 0, "description": "index in the stage's constant blocks (rd_state shaders.*.cbuffers)"},
          "offset": {"type": "integer", "minimum": 0}, "size": {"type": "integer", "minimum": 0, "description": "bytes; 0 = to the end (default: the layout's size x count, or 256)"},
          "layout": {"type": "string", "description": "struct name: FrameHeader, bloom::Material, ..."},
          "count": {"type": "integer", "minimum": 1}, "header": HDR}),
    tool("rd_texture", "Save a texture to PNG as it is after an event: a resource, or the event's render target slot (default 0) or its depth target (slot='depth').",
         {"capture": C, "event": E, "out": {"type": "string", "description": "the .png path"}, "resource": RES,
          "slot": {"type": "string", "description": "0..7 or depth"},
          "mip": {"type": "integer", "minimum": 0}, "slice": {"type": "integer", "minimum": 0}},
         ["event", "out"]),
    tool("rd_diff", "Compare two events (of two captures, or of one): the pipeline state field by field (resource ids ignored, names compared), the action's arguments, the bytes of the constant buffers bound (decoded by layouts when given), and with targets=true the render/depth targets' contents after the events (hash, min/max).",
         {"a": C, "event_a": E, "b": C, "event_b": E,
          "layouts": {"type": "object", "description": "{\"<stage>:<cbuffer index>\": \"<struct>\"}, e.g. {\"ms:0\": \"Push\"}"},
          "header": HDR, "targets": {"type": "boolean"},
          "limit": {"type": "integer", "minimum": 1, "description": "differences listed at most (default 200)"}},
         ["event_a", "event_b"]),
    tool("rd_pixel_history", "History of one pixel up to an event: every event that touched it with what failed (culled, clipped, depth/stencil test, discarded, ...), the value before, the shader's output and the value after. Of the event's render target slot (default 0), its depth (slot='depth') or a resource.",
         {"capture": C, "event": E, "x": {"type": "integer", "minimum": 0}, "y": {"type": "integer", "minimum": 0},
          "resource": RES, "slot": {"type": "string", "description": "0..7 or depth"},
          "mip": {"type": "integer", "minimum": 0}, "slice": {"type": "integer", "minimum": 0}},
         ["event", "x", "y"]),
    tool("rd_debug_pixel", "Debug the pixel shader at (x, y) of an event (RenderDoc's shader debugger run to the end): inputs, constant blocks, the final value of every variable written, the source variables' mapping; steps > 0 also the first steps with their changes.",
         {"capture": C, "event": E, "x": {"type": "integer", "minimum": 0}, "y": {"type": "integer", "minimum": 0},
          "sample": {"type": "integer", "minimum": 0}, "primitive": {"type": "integer", "minimum": 0},
          "steps": {"type": "integer", "minimum": 0}, "registers": REG},
         ["event", "x", "y"]),
    tool("rd_debug_vertex", "Debug the vertex shader of a draw for one vertex (0-based in the draw; the index buffer and offsets applied): as rd_debug_pixel.",
         {"capture": C, "event": E, "vertex": {"type": "integer", "minimum": 0},
          "instance": {"type": "integer", "minimum": 0}, "view": {"type": "integer", "minimum": 0},
          "steps": {"type": "integer", "minimum": 0}, "registers": REG},
         ["event", "vertex"]),
    tool("rd_calls", "The API calls of events from_eid..to_eid with their parameters as the capture recorded them (structured data: descriptors, barriers, root arguments, ...). -> {calls, truncated, next_eid}.",
         {"capture": C, "from_eid": E, "to_eid": E, "limit": {"type": "integer", "minimum": 1, "description": "default 50"}},
         ["from_eid"]),
]
BY_NAME = {t["name"]: t for t in TOOLS}


def t_open(path, name=None):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"no file {path}")
    name = name or p.stem
    prune()
    if name in CAPS:
        raise RuntimeError(f"a capture named {name!r} is open ({CAPS[name].path}); rd_close it or pass another name")
    w = Worker(p)
    try:
        acts = actions(w)
    except BaseException:
        w.close()
        raise
    CAPS[name] = w
    draws = sum(1 for a in acts if has_flag(a, KINDS["draws"]))
    return {"capture": name, **w.info, "actions": len(acts), "draws": draws}


def t_close(capture=None, all=False):
    if all:
        names = list(CAPS)
    else:
        w = cap(capture)
        names = [n for n, x in CAPS.items() if x is w]
    for n in names:
        CAPS.pop(n).close()
    return {"closed": names, "open": list(CAPS)}


def t_captures():
    return [{"capture": n, "path": w.path, **w.info} for n, w in CAPS.items()]


KINDS = {"draws": ("Drawcall", "MeshDispatch"), "dispatches": ("Dispatch",), "work": ("Drawcall", "MeshDispatch", "Dispatch"),
         "markers": ("PushMarker", "SetMarker"), "copies": ("Copy", "Resolve"), "clears": ("Clear",)}


def has_flag(a, names):
    flags = a["flags"].split("|")
    return any(n in flags for n in names)


def t_draws(capture=None, filter=None, kind="all", from_eid=None, to_eid=None, limit=500):
    rx = re.compile(filter, re.I) if filter else None
    lines, n = [], 0
    for a in actions(cap(capture)):
        if from_eid is not None and a["eid"] < from_eid or to_eid is not None and a["eid"] > to_eid:
            continue
        if kind != "all" and not has_flag(a, KINDS[kind]):
            continue
        path = "/".join(a["path"])
        if rx and not (rx.search(a["name"]) or rx.search(path)):
            continue
        n += 1
        if len(lines) < limit:
            lines.append(action_line(a, show_path=kind != "all" or rx is not None))
    if n > limit:
        lines.append(f"... {n - limit} more (limit {limit}; narrow with filter/from_eid/kind)")
    return "\n".join(lines) or "(none)"


def action_line(a, show_path):
    s = f"{a['eid']:>6} {'  ' * a['depth']}{a['name']}"
    args = []
    for k in ("numIndices", "numInstances", "indexOffset", "baseVertex", "vertexOffset", "instanceOffset"):
        if k in a:
            args.append(f"{k}={a[k]}")
    if "dispatch" in a:
        args.append("groups=" + "x".join(map(str, a["dispatch"])))
    if args:
        s += "  (" + ", ".join(args) + ")"
    if "outputs" in a or "depthOut" in a:
        s += "  -> " + ", ".join(a.get("outputs", []) + ([f"depth {a['depthOut']}"] if "depthOut" in a else []))
    if "copy" in a:
        s += f"  {a['copy'][0]} -> {a['copy'][1]}"
    if show_path and a["path"]:
        s += "   [" + "/".join(a["path"]) + "]"
    return s


def t_state(capture=None, event=0, section=None):
    st = cap(capture, event).call("state", eid=event)
    if section:
        if section not in st:
            raise RuntimeError(f"no section {section!r}; there are: {', '.join(st)}")
        return {section: st[section]}
    return st


def t_resources(capture=None, filter=None, type=None, limit=200):
    rx = re.compile(filter, re.I) if filter else None
    w = cap(capture)
    rows = [r for r in w.call("resources") if (not rx or rx.search(r["name"]))
            and (not type or r["type"] == type)]
    out = rows[:limit]
    return {"items": out, "truncated": len(rows) > limit}


def layouts_of(header):
    h = header or os.environ.get("RD_LAYOUTS")
    if not h:
        raise RuntimeError("layout needs a header: pass header or set RD_LAYOUTS")
    return rd_layouts.load(h)


def read_bound(w, event, stage, index, offset=0, size=None):
    """-> (descriptor info, bytes) of a constant buffer bound at an event."""
    cb = w.call("cbuffer", eid=event, stage=stage, index=index)
    if not cb["resource"]:
        raise RuntimeError(f"event {event}: {stage} cbuffer {index} is not bound")
    n = cb["size"] - offset if size is None else size
    if n <= 0:
        return cb, b""
    data = base64.b64decode(w.call("buffer", resource=cb["resource"], offset=cb["offset"] + offset, size=n,
                                   eid=event)["data"])
    return cb, data


def t_buffer(capture=None, resource=None, event=None, stage=None, cbuffer=None, offset=0, size=None,
             layout=None, count=1, header=None):
    w = cap(capture, event)
    lay = layouts_of(header) if layout else None
    rec = lay.size(layout) if lay else 0
    if size is None and lay:
        size = rec * count
    most = LAYOUT_MAX if lay else HEXDUMP_MAX
    cut = False
    if resource is not None:
        if stage is not None or cbuffer is not None:
            raise BadParams("rd_buffer: resource, or event + stage + cbuffer - not both")
        if event is None:
            event = w.last_eid  # the contents at the end of the frame, not wherever the replay last was
        if size is None:
            size = 256
        n = most if size == 0 or size > most else size  # 0: to the end - of a buffer that may be hundreds of MB
        src = {"resource": resource, "event": event, "offset": offset}
        data = base64.b64decode(w.call("buffer", resource=resource, offset=offset, size=n, eid=event)["data"])
        cut = n < size or size == 0 and len(data) == most
    elif event is not None and stage is not None and cbuffer is not None:
        # no size (or 0): what the binding's view covers, not past it into the buffer's neighbours
        src, data = read_bound(w, event, stage, cbuffer, offset, min(size, most) if size else None)
        cut = bool(size and size > most) or len(data) > most
        data = data[:most]
        src["at"] = offset
    else:
        raise BadParams("rd_buffer: needs resource (event optional), or event + stage + cbuffer")
    src["bytes"] = len(data)
    if cut:
        src["limited_to"] = most
    if not lay:
        return json.dumps(src, ensure_ascii=False) + "\n" + hexdump(data, offset)
    recs = [lay.decode(layout, data, k * rec) for k in range(count) if k * rec < len(data)]
    return {**src, "layout": lay.find(layout).name, "recordSize": rec,
            "records" if count > 1 else "record": recs if count > 1 else (recs[0] if recs else None)}


def hexdump(data, base=0):
    import struct
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        words = [struct.unpack_from("<I", chunk, k)[0] for k in range(0, len(chunk) - 3, 4)]
        floats = [struct.unpack_from("<f", chunk, k)[0] for k in range(0, len(chunk) - 3, 4)]
        lines.append(f"{base + i:08x}  {chunk.hex(' '):<47}  " + " ".join(f"{x:08x}" for x in words) +
                     "  | " + " ".join(f"{x:.6g}" for x in floats))
    return "\n".join(lines)


def t_texture(capture=None, event=0, out=None, resource=None, slot=None, mip=None, slice=None):
    out = str(Path(out).resolve())
    if not out.lower().endswith(".png"):
        raise BadParams("rd_texture: out must be a .png path")
    w = cap(capture, event)
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    return w.call("texture_save", eid=event, path=out, resource=resource, slot=slot, mip=mip, slice=slice)


# --- diff ---

def norm(v):
    """Resource names without their ids (a capture's ids are its own); RenderDoc's made-up names ('@123') -> '@'."""
    if isinstance(v, str):
        return re.sub(r"@\d+$", "@", v)
    if isinstance(v, list):
        return [norm(x) for x in v]
    if isinstance(v, dict):
        return {k: norm(x) for k, x in v.items()}
    return v


def action_of(w, eid):
    a = next((a for a in actions(w) if a["eid"] == eid), None)
    if a is None:
        raise RuntimeError(f"no action at event {eid} in {w.path}")
    return {k: v for k, v in a.items() if k not in ("eid", "depth")}


def diff_flat(fa, fb, prefix, out):
    for k in sorted(set(fa) | set(fb), key=str):
        x, y = fa.get(k, "<absent>"), fb.get(k, "<absent>")
        if x != y and not (x != x and y != y):  # NaN on both sides is no difference
            out.append({"field": f"{prefix}{k}", "a": x, "b": y})


def descriptor_key(d):
    """A shader binding by its name; a bindless heap entry by the resource it holds (two builds put the same
    resource at other heap indices - those indices are in the constants that carry them)."""
    if d["slot"].startswith("heap["):
        res = d.get("resource")
        if not res or res == "@":  # a made-up name says nothing: by the heap slot then
            return f"{d['slot']} {d['type']}"
        view = " ".join(str(d[k]) for k in ("format", "mips", "slices") if k in d)
        return f"heap {d['type']} {res} {view}".rstrip()
    return f"{'/'.join(d['stages'])} {d['slot']}"


def by_key(descs):
    """key -> [descriptors] (the same resource and view in two heap slots: two entries, compared in order)."""
    out = {}
    for d in descs:
        out.setdefault(descriptor_key(d), []).append(d)
    return out


def descriptor_text(d):
    return " ".join(str(x) for x in (d["slot"], d.get("type"), d.get("resource"), d.get("format"), "/".join(d["stages"]))
                    if x)


def t_diff(a=None, event_a=0, b=None, event_b=0, layouts=None, header=None, targets=False, limit=200):
    wa, wb = cap(a, event_a), cap(b, event_b)
    sa, sb = norm(wa.call("state", eid=event_a)), norm(wb.call("state", eid=event_b))
    diffs = []
    diff_flat(rd_layouts.flatten(norm(action_of(wa, event_a))), rd_layouts.flatten(norm(action_of(wb, event_b))),
              "action.", diffs)
    da, db = by_key(sa.pop("descriptors")), by_key(sb.pop("descriptors"))
    sa.pop("eid"), sb.pop("eid")
    diff_flat(rd_layouts.flatten(sa), rd_layouts.flatten(sb), "", diffs)
    for k in sorted(set(da) | set(db)):
        xa, xb = da.get(k, []), db.get(k, [])
        for n in range(max(len(xa), len(xb))):
            tag = f"descriptor {k}" + (f" #{n}" if max(len(xa), len(xb)) > 1 else "")
            if n >= len(xa) or n >= len(xb):
                diffs.append({"field": tag, "a": descriptor_text(xa[n]) if n < len(xa) else "<absent>",
                              "b": descriptor_text(xb[n]) if n < len(xb) else "<absent>"})
            else:
                diff_flat(rd_layouts.flatten(xa[n]), rd_layouts.flatten(xb[n]), tag + ": ", diffs)
    # constant buffers: the bytes, by layout where one is given; one buffer bound to several stages read once
    layouts = layouts or {}
    lay = layouts_of(header) if layouts else None
    for struct in layouts.values():
        lay.find(struct)  # an unknown name refused before anything is read
    keys = sorted({f"{stage}:{i}" for stage, sh in sa["shaders"].items() for i in range(len(sh["cbuffers"]))} &
                  {f"{stage}:{i}" for stage, sh in sb["shaders"].items() for i in range(len(sh["cbuffers"]))})
    groups = {}  # (where a's is, where b's is) -> [keys]
    for key in keys:
        stage, i = key.split(":")
        try:
            ca = wa.call("cbuffer", eid=event_a, stage=stage, index=int(i))
            cb = wb.call("cbuffer", eid=event_b, stage=stage, index=int(i))
        except RuntimeError as e:
            diffs.append({"field": f"cbuffer {key}", "error": str(e)})
            continue
        groups.setdefault((ca["resource"], ca["offset"], cb["resource"], cb["offset"]), []).append(key)
    compared = []
    for same in groups.values():
        key = same[0]
        stage, i = key.split(":")
        name = "=".join(same)
        try:
            _, xa = read_bound(wa, event_a, stage, int(i))
            _, xb = read_bound(wb, event_b, stage, int(i))
        except RuntimeError as e:
            diffs.append({"field": f"cbuffer {name}", "error": str(e)})
            continue
        compared.append(name)
        struct = next((layouts[k] for k in same if k in layouts), None)
        if struct:
            diff_flat(rd_layouts.flatten(lay.decode(struct, xa)), rd_layouts.flatten(lay.decode(struct, xb)),
                      f"cbuffer {name} {struct}.", diffs)
        elif xa != xb:
            words = [(k, xa[k:k + 4].hex(), xb[k:k + 4].hex()) for k in range(0, max(len(xa), len(xb)), 4)
                     if xa[k:k + 4] != xb[k:k + 4]]
            diffs.append({"field": f"cbuffer {name} bytes", "sizes": [len(xa), len(xb)], "words_differing": len(words),
                          "first": [{"offset": k, "a": p, "b": q} for k, p, q in words[:16]]})
    out = {"a": f"{wa.path} @{event_a}", "b": f"{wb.path} @{event_b}", "cbuffers_compared": compared}
    unused = sorted(k for k in layouts if not any(k in c.split("=") for c in compared))
    if unused:
        out["layouts_unused"] = unused  # no constant buffer bound there on both sides
    if targets:
        tg = []
        slots = sorted({str(t["slot"]) for st in (sa, sb) for t in st.get("renderTargets", [])}) + \
            (["depth"] if sa.get("depthTarget") or sb.get("depthTarget") else [])
        for slot in slots:
            try:
                ha = wa.call("texture_hash", eid=event_a, slot=slot)
                hb = wb.call("texture_hash", eid=event_b, slot=slot)
            except RuntimeError as e:
                tg.append({"slot": slot, "error": str(e)})
                continue
            tg.append({"slot": slot, "same": ha["sha1"] == hb["sha1"], "a": ha, "b": hb})
        out["targets"] = tg
    out["differences"] = len(diffs)
    out["items"] = diffs[:limit]
    out["truncated"] = len(diffs) > limit
    return out


def t_pixel_history(capture=None, event=0, x=0, y=0, resource=None, slot=None, mip=None, slice=None):
    w = cap(capture, event)
    r = w.call("pixel_history", eid=event, x=x, y=y, resource=resource, slot=slot, mip=mip, slice=slice)
    names = {a["eid"]: a["name"] for a in actions(w)}
    for m in r["modifications"]:
        m["action"] = names.get(m["eid"])
    return r


def t_debug_pixel(capture=None, event=0, x=0, y=0, sample=None, primitive=None, steps=0, registers=False):
    return cap(capture, event).call("debug", eid=event, what="pixel", x=x, y=y, sample=sample, primitive=primitive,
                                    steps=steps, registers=registers)


def t_debug_vertex(capture=None, event=0, vertex=0, instance=0, view=0, steps=0, registers=False):
    return cap(capture, event).call("debug", eid=event, what="vertex", vertex=vertex, instance=instance, view=view,
                                    steps=steps, registers=registers)


def t_calls(capture=None, from_eid=0, to_eid=None, limit=50):
    w = cap(capture)
    return w.call("calls", first=from_eid, last=from_eid if to_eid is None else to_eid, limit=limit)


IMPL = {"rd_open": t_open, "rd_close": t_close, "rd_captures": t_captures, "rd_draws": t_draws, "rd_state": t_state,
        "rd_resources": t_resources, "rd_buffer": t_buffer, "rd_texture": t_texture, "rd_diff": t_diff,
        "rd_pixel_history": t_pixel_history, "rd_debug_pixel": t_debug_pixel, "rd_debug_vertex": t_debug_vertex,
        "rd_calls": t_calls}


def call_tool(name, args):
    t = BY_NAME.get(name)
    if not t:
        raise BadParams(f"unknown tool {name}")
    check_args(t, args)
    if name in ("rd_texture", "rd_pixel_history"):
        if "slot" in args and not re.fullmatch(r"[0-7]|depth", args["slot"]):
            raise BadParams(f"{name}: slot must be 0..7 or depth")
        if "slot" in args and "resource" in args:
            raise BadParams(f"{name}: resource or slot, not both")
    if name == "rd_diff" and any(not isinstance(v, str) for v in (args.get("layouts") or {}).values()):
        raise BadParams("rd_diff: layouts maps '<stage>:<index>' to a struct name")
    res = IMPL[name](**args)
    return res if isinstance(res, str) else dumps(res)


def dumps(v, indent=""):
    """JSON indented, but what fits in a line (a descriptor, a blend, a matrix row) kept on one."""
    flat = json.dumps(v, ensure_ascii=False)
    if len(flat) + len(indent) <= 120 or not isinstance(v, (dict, list)) or not v:
        return flat
    inner = indent + " "
    if isinstance(v, dict):
        items = [f"{inner}{json.dumps(k, ensure_ascii=False)}: {dumps(x, inner)}" for k, x in v.items()]
        return "{\n" + ",\n".join(items) + "\n" + indent + "}"
    return "[\n" + ",\n".join(inner + dumps(x, inner) for x in v) + "\n" + indent + "]"


def handle(req):
    method = req["method"]
    params = req.get("params", {})
    if not isinstance(params, dict):
        raise BadParams("params must be an object")
    if method == "initialize":
        asked = params.get("protocolVersion")
        return {"protocolVersion": asked if asked in PROTOCOLS else PROTOCOLS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "renderdoc", "version": "1.0"},
                "instructions": f"RenderDoc captures (RETools, {ROOT.as_posix()}/README.md). rd_open a .rdc, rd_draws to "
                                "find the events, rd_state / rd_buffer / rd_texture at an event, rd_diff two events."}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        name, args = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(args, dict):
            raise BadParams("tools/call: name must be a string and arguments an object")
        try:
            return {"content": [{"type": "text", "text": call_tool(name, dict(args))}]}
        except BadParams:
            raise
        except Exception as e:
            msg = str(e) if isinstance(e, (RuntimeError, ValueError, OSError, re.error)) else traceback.format_exc(limit=3)
            return {"content": [{"type": "text", "text": msg}], "isError": True}
    if method == "ping":
        return {}
    if method.startswith("notifications/"):
        return None
    raise UnknownMethod(method)


def main():
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    try:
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
                send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": f"invalid request: {e}"}})
                continue
            try:
                res = handle(req)
                if is_request:
                    send({"jsonrpc": "2.0", "id": mid, "result": res})
            except Exception as e:
                if not is_request:
                    continue
                code, msg = ((-32602, str(e)) if isinstance(e, BadParams) else
                             (-32601, f"method not found: {e}") if isinstance(e, UnknownMethod) else (-32603, str(e)))
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": msg}})
    finally:
        for w in list(CAPS.values()):
            w.close()
        CAPS.clear()


if __name__ == "__main__":
    main()
