"""MonoGame effects (MGFX) for DirectX games: dump the ones a game ships, build new ones from HLSL.

    rt fx dump <file.xnb|file.mgfx> [--asm]      structure as JSON (constant buffers, shaders, samplers, parameters,
                                                  techniques); --asm adds the disassembly of every shader
    rt fx build <src.hlsl> -o <out.mgfx> --pass TECH/PASS:ps=ENTRY[,vs=ENTRY] [--pass ...] [--version 8]
                                                  compile with d3dcompiler_47 (ps_4_0 / vs_4_0) and write an MGFX
                                                  effect that `new Effect(GraphicsDevice, bytes)` loads

The container layout follows MonoGame's Effect/Shader readers (MonoGame.Framework, DirectX profile = 1). Version 8 is
MonoGame 3.6; 3.7 reads 9 and 3.8 reads 10 with other layouts - check `Effect.MGFXHeader.MGFXVersion` of the game
(rt net decompile ... -t Microsoft.Xna.Framework.Graphics.Effect) before using another version.

Textures and samplers: declare DX10 style, `Texture2D Name : register(tN); SamplerState S : register(sN);` and sample
`Name.Sample(S, uv)`. Each texture becomes an effect parameter (Object/Texture2D); a sampler with the same slot number
as the texture is bound to it, with no state of its own: the device's SamplerStates[N] apply (what SpriteBatch.Begin
sets for slot 0). Without a vertex shader a pass keeps SpriteBatch's own: take (float4 pos : SV_Position,
float4 color : COLOR0, float2 uv : TEXCOORD0) in the pixel shader.
"""
import argparse
import ctypes
import hashlib
import io
import json
import re
import struct
import sys
from ctypes import POINTER, byref, c_char_p, c_size_t, c_uint, c_void_p

MGFX = b"MGFX"
PROFILE_DX = 1


class FxError(Exception):
    pass


# ---------------------------------------------------------------- d3dcompiler_47

def _d3d():
    d = ctypes.WinDLL("d3dcompiler_47.dll")
    d.D3DCompile.argtypes = [c_void_p, c_size_t, c_char_p, c_void_p, c_void_p, c_char_p, c_char_p, c_uint, c_uint,
                             POINTER(c_void_p), POINTER(c_void_p)]
    d.D3DDisassemble.argtypes = [c_void_p, c_size_t, c_uint, c_char_p, POINTER(c_void_p)]
    d.D3DReflect.argtypes = [c_void_p, c_size_t, c_void_p, POINTER(c_void_p)]
    return d


def _vcall(obj, index, restype, *args):
    """Call method `index` of a COM-style vtable (`obj` = interface pointer)."""
    vt = ctypes.cast(ctypes.cast(obj, POINTER(c_void_p))[0], POINTER(c_void_p))
    fn = ctypes.CFUNCTYPE(restype, c_void_p, *[a[0] for a in args])(vt[index])
    return fn(obj, *[a[1] for a in args])


def _blob(b):
    ptr = _vcall(b, 3, c_void_p)
    size = _vcall(b, 4, c_size_t)
    return ctypes.string_at(ptr, size)


def compile_hlsl(src: bytes, name: str, entry: str, target: str) -> bytes:
    d = _d3d()
    code, err = c_void_p(), c_void_p()
    flags = 1 << 15  # D3DCOMPILE_OPTIMIZATION_LEVEL3
    hr = d.D3DCompile(src, len(src), name.encode(), None, None, entry.encode(), target.encode(), flags, 0,
                      byref(code), byref(err))
    msg = _blob(err).decode("ascii", "replace") if err.value else ""
    if hr != 0:
        raise FxError(f"{entry} ({target}): compile failed\n{msg}")
    if msg.strip():
        print(msg.strip(), file=sys.stderr)
    return _blob(code)


def disassemble(code: bytes) -> str:
    d = _d3d()
    out = c_void_p()
    if d.D3DDisassemble(code, len(code), 0, None, byref(out)) != 0:
        return "(disassembly failed)"
    return _blob(out).decode("ascii", "replace")


_SAMPLE_T = re.compile(r"(?<![\w.])t(\d+)(?![\w])")
_SAMPLE_S = re.compile(r"(?<![\w.])s(\d+)(?![\w])")


def sample_pairs(code: bytes) -> dict:
    """{texture slot: {sampler slots}} as the bytecode's instructions use them (sample, sample_l, gather4, lod...: an
    instruction naming a tN and an sN); reflection lists both kinds of slots but not which reads which."""
    text = disassemble(code)
    if text == "(disassembly failed)":
        raise FxError("the shader could not be disassembled: which sampler reads which texture is unknown")
    pairs = {}
    for ln in text.splitlines():
        ln = ln.split("//")[0].strip()
        if not ln or ln.startswith("dcl_"):
            continue
        ts, ss = _SAMPLE_T.findall(ln), _SAMPLE_S.findall(ln)
        for t in ts:
            for s in ss:
                pairs.setdefault(int(t), set()).add(int(s))
    return pairs


# ID3D11ShaderReflection: {8d536ca1-0cca-4956-a837-786963755584}
_IID_REFLECT = (ctypes.c_ubyte * 16).from_buffer_copy(
    struct.pack("<IHH8B", 0x8d536ca1, 0x0cca, 0x4956, 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84))
_U, _P = c_uint, c_void_p


def _cstr(p):
    return ctypes.string_at(p).decode() if p else ""


def reflect(code: bytes) -> dict:
    """Constant buffers (with variables), bound resources and the input signature of compiled bytecode."""
    d = _d3d()
    r = c_void_p()
    if d.D3DReflect(code, len(code), ctypes.addressof(_IID_REFLECT), byref(r)) != 0:
        raise FxError("D3DReflect failed")
    desc = ctypes.create_string_buffer(512)
    _vcall(r, 3, ctypes.c_long, (_P, desc))                                   # GetDesc
    ncb, nres, nin = struct.unpack_from("<III", desc, 20)                     # ConstantBuffers, BoundResources, InputParameters
    cbs = []
    for i in range(ncb):
        cb = _vcall(r, 4, c_void_p, (_U, i))                                  # GetConstantBufferByIndex
        bd = ctypes.create_string_buffer(64)
        _vcall(cb, 0, ctypes.c_long, (_P, bd))
        name = _cstr(struct.unpack_from("<Q", bd, 0)[0])
        nvar, size = struct.unpack_from("<II", bd, 12)
        variables = []
        for v in range(nvar):
            var = _vcall(cb, 1, c_void_p, (_U, v))                            # GetVariableByIndex
            vd = ctypes.create_string_buffer(64)
            _vcall(var, 0, ctypes.c_long, (_P, vd))
            vname = _cstr(struct.unpack_from("<Q", vd, 0)[0])
            offset, vsize = struct.unpack_from("<II", vd, 8)
            default = struct.unpack_from("<Q", vd, 24)[0]
            t = _vcall(var, 1, c_void_p)                                      # GetType
            td = ctypes.create_string_buffer(64)
            _vcall(t, 0, ctypes.c_long, (_P, td))
            cls, typ, rows, cols, elements, members = struct.unpack_from("<6I", td, 0)
            variables.append({"name": vname, "offset": offset, "size": vsize, "class": cls, "type": typ, "rows": rows,
                              "cols": cols, "elements": elements, "members": members,
                              "default": ctypes.string_at(default, vsize) if default else b"\0" * vsize})
        cbs.append({"name": name, "size": size, "variables": variables})
    res = []
    for i in range(nres):
        bd = ctypes.create_string_buffer(64)
        _vcall(r, 6, ctypes.c_long, (_U, i), (_P, bd))                        # GetResourceBindingDesc
        name = _cstr(struct.unpack_from("<Q", bd, 0)[0])
        typ, point, count, flags, ret, dim = struct.unpack_from("<6I", bd, 8)
        res.append({"name": name, "type": typ, "slot": point, "count": count, "dim": dim})
    inputs = []
    for i in range(nin):
        pd = ctypes.create_string_buffer(64)
        _vcall(r, 7, ctypes.c_long, (_U, i), (_P, pd))                        # GetInputParameterDesc
        inputs.append({"semantic": _cstr(struct.unpack_from("<Q", pd, 0)[0]), "index": struct.unpack_from("<I", pd, 8)[0],
                       "register": struct.unpack_from("<I", pd, 12)[0]})
    return {"cbuffers": cbs, "resources": res, "inputs": inputs}


# ---------------------------------------------------------------- MGFX reader (mirror of MonoGame's)

class _R:
    def __init__(self, b, pos=0):
        self.b, self.p = b, pos

    def u8(self):
        v = self.b[self.p]; self.p += 1; return v

    def i16(self):
        v = struct.unpack_from("<h", self.b, self.p)[0]; self.p += 2; return v

    def u16(self):
        v = struct.unpack_from("<H", self.b, self.p)[0]; self.p += 2; return v

    def i32(self):
        v = struct.unpack_from("<i", self.b, self.p)[0]; self.p += 4; return v

    def f32(self):
        v = struct.unpack_from("<f", self.b, self.p)[0]; self.p += 4; return v

    def boolean(self):
        return self.u8() != 0

    def bytes(self, n):
        v = self.b[self.p:self.p + n]; self.p += n; return v

    def string(self):
        n, shift = 0, 0
        while True:
            c = self.u8()
            n |= (c & 0x7F) << shift
            shift += 7
            if not c & 0x80:
                break
        return self.bytes(n).decode("utf-8")


_PCLASS = ["Scalar", "Vector", "Matrix", "Object", "Struct"]
_PTYPE = ["Void", "Bool", "Int32", "Single", "String", "Texture", "Texture1D", "Texture2D", "Texture3D", "TextureCube"]


def _read_params(r):
    out = []
    for _ in range(r.u8()):
        cls, typ = r.u8(), r.u8()
        p = {"class": _PCLASS[cls], "type": _PTYPE[typ], "name": r.string(), "semantic": r.string()}
        if r.u8():
            raise FxError("annotations are not supported")
        p["rows"], p["cols"] = r.u8(), r.u8()
        el, mem = _read_params(r), _read_params(r)
        if el: p["elements"] = el
        if mem: p["members"] = mem
        if not el and not mem and typ in (1, 2):
            p["value"] = [r.i32() for _ in range(p["rows"] * p["cols"])]
        elif not el and not mem and typ == 3:
            p["value"] = [round(r.f32(), 6) for _ in range(p["rows"] * p["cols"])]
        out.append(p)
    return out


def parse(data: bytes, asm=False) -> dict:
    at = data.find(MGFX)
    if at < 0:
        raise FxError("no MGFX effect in the file")
    r = _R(data, at + 4)
    fx = {"offset": at, "version": r.u8(), "profile": r.u8(), "key": r.i32()}
    if fx["version"] != 8:
        raise FxError(f"MGFX version {fx['version']}: this reader knows 8 (MonoGame 3.6)")
    fx["cbuffers"] = []
    for _ in range(r.u8()):
        cb = {"name": r.string(), "size": r.i16()}
        cb["params"] = [{"param": r.u8(), "offset": r.u16()} for _ in range(r.u8())]
        fx["cbuffers"].append(cb)
    fx["shaders"] = []
    for _ in range(r.u8()):
        sh = {"stage": "vertex" if r.boolean() else "pixel"}
        code = r.bytes(r.i32())
        sh["bytes"] = len(code)
        sh["samplers"] = []
        for _ in range(r.u8()):
            s = {"type": r.u8(), "texture_slot": r.u8(), "sampler_slot": r.u8()}
            if r.boolean():
                s["state"] = {"address": [r.u8(), r.u8(), r.u8()], "border": list(r.bytes(4)), "filter": r.u8(),
                              "max_aniso": r.i32(), "max_mip": r.i32(), "lod_bias": r.f32()}
            s["name"], s["param"] = r.string(), r.u8()
            sh["samplers"].append(s)
        sh["cbuffers"] = [r.u8() for _ in range(r.u8())]
        sh["attributes"] = [{"name": r.string(), "usage": r.u8(), "index": r.u8(), "location": r.i16()} for _ in range(r.u8())]
        if asm:
            sh["asm"] = disassemble(bytes(code))
        fx["shaders"].append(sh)
    fx["params"] = _read_params(r)
    fx["techniques"] = []
    for _ in range(r.u8()):
        t = {"name": r.string()}
        if r.u8():
            raise FxError("annotations are not supported")
        t["passes"] = []
        for _ in range(r.u8()):
            p = {"name": r.string()}
            if r.u8():
                raise FxError("annotations are not supported")
            vs, ps = r.u8(), r.u8()
            p["vs"], p["ps"] = (None if vs == 255 else vs), (None if ps == 255 else ps)
            if r.boolean(): p["blend"] = list(r.bytes(14 + 4))
            if r.boolean(): p["depth"] = list(r.bytes(1 * 4 + 1 + 1 + 1 + 4 + 1 + 1 + 1 + 1 + 4 + 1 + 4 + 1))
            if r.boolean(): p["raster"] = list(r.bytes(1 + 4 + 1 + 1 + 1 + 4))
            t["passes"].append(p)
        fx["techniques"].append(t)
    fx["end"] = r.p
    fx["trailing"] = len(data) - r.p
    return fx


# ---------------------------------------------------------------- MGFX writer

class _W:
    def __init__(self):
        self.b = io.BytesIO()

    def u8(self, v):
        if not 0 <= v <= 255:
            raise FxError(f"value {v} does not fit a byte")
        self.b.write(bytes([v]))

    def i16(self, v): self.b.write(struct.pack("<h", v))
    def u16(self, v): self.b.write(struct.pack("<H", v))
    def i32(self, v): self.b.write(struct.pack("<i", v))
    def f32(self, v): self.b.write(struct.pack("<f", v))
    def raw(self, v): self.b.write(v)

    def string(self, s):
        e = s.encode("utf-8")
        n = len(e)
        while True:
            c = n & 0x7F
            n >>= 7
            self.b.write(bytes([c | (0x80 if n else 0)]))
            if not n:
                break
        self.b.write(e)


_D3D_CLASS = {0: 0, 1: 1, 2: 2, 3: 2}         # scalar, vector, matrix rows/columns -> MonoGame class
_D3D_TYPE = {1: 1, 2: 2, 3: 3}                 # bool, int, float
_USAGE = {"POSITION": 0, "SV_POSITION": 0, "COLOR": 1, "TEXCOORD": 2, "NORMAL": 3, "BINORMAL": 4, "TANGENT": 5,
          "BLENDINDICES": 6, "BLENDWEIGHT": 7, "DEPTH": 8, "FOG": 9, "PSIZE": 10}


def build(src_path, out_path, passes, version=8):
    if version != 8:
        raise FxError("only MGFX version 8 (MonoGame 3.6) is implemented")
    src = open(src_path, "rb").read()
    # techniques -> passes -> shader indices; each distinct entry compiled once
    shaders, shader_index = [], {}

    def shader(stage, entry):
        if not entry:
            return 255
        key = (stage, entry)
        if key not in shader_index:
            code = compile_hlsl(src, src_path, entry, ("vs" if stage == "vertex" else "ps") + "_4_0")
            shader_index[key] = len(shaders)
            shaders.append({"stage": stage, "entry": entry, "code": code, "refl": reflect(code)})
        return shader_index[key]

    techniques = {}
    for spec in passes:
        try:
            names, ents = spec.split(":", 1)
            tech, pas = names.split("/", 1)
            kv = dict(e.split("=", 1) for e in ents.split(","))
        except ValueError:
            raise FxError(f"--pass {spec!r}: expected TECH/PASS:ps=ENTRY[,vs=ENTRY]")
        techniques.setdefault(tech, []).append((pas, shader("vertex", kv.get("vs")), shader("pixel", kv.get("ps"))))

    # parameters: constant buffer variables, then textures; constant buffers shared by name + layout
    params, param_index = [], {}
    cbuffers, cb_index = [], {}
    for sh in shaders:
        sh["cbs"] = []
        for cb in sh["refl"]["cbuffers"]:
            # the variables' types belong to the layout: float4 Color and int4 Color share name, size and offset,
            # and a shared entry would skip the check below
            layout = (cb["name"], cb["size"], tuple((v["name"], v["offset"], v["class"], v["type"], v["rows"], v["cols"],
                                                     v["elements"], v["members"]) for v in cb["variables"]))
            if layout not in cb_index:
                entries = []
                for v in cb["variables"]:
                    if v["elements"] or v["members"] or v["class"] not in _D3D_CLASS or v["type"] not in _D3D_TYPE:
                        raise FxError(f"{v['name']}: only scalar / vector / matrix bool, int and float are supported")
                    if v["name"] not in param_index:
                        param_index[v["name"]] = len(params)
                        params.append({"kind": "value", **v})
                    else:  # one parameter for one name: the shaders must agree on what it is
                        p = params[param_index[v["name"]]]
                        shape = lambda q: (q.get("kind"), q.get("class"), q.get("type"), q.get("rows"), q.get("cols"))
                        if shape(p) != shape({"kind": "value", **v}):
                            raise FxError(f"{v['name']}: declared differently in two shaders (one effect parameter per name)")
                    entries.append((param_index[v["name"]], v["offset"]))
                cb_index[layout] = len(cbuffers)
                cbuffers.append({"name": cb["name"], "size": cb["size"], "entries": entries})
            sh["cbs"].append(cb_index[layout])
    for sh in shaders:
        sh["samplers"] = []
        res = sh["refl"]["resources"]
        textures = [x for x in res if x["type"] == 2]
        used = sample_pairs(sh["code"]) if textures else {}
        for x in textures:
            if x["dim"] != 4:
                raise FxError(f"{x['name']}: only Texture2D is supported")
            if x["name"] not in param_index:
                param_index[x["name"]] = len(params)
                params.append({"kind": "texture", "name": x["name"]})
            elif params[param_index[x["name"]]]["kind"] != "texture":
                raise FxError(f"{x['name']}: a texture and a value of the same name")
            # MonoGame binds a texture parameter through one sampler entry (texture slot, sampler slot): the sampler is
            # the one the shader's sample instructions read it with; a texture read only with Load keeps sN = tN
            t = x["slot"]
            ss = used.get(t, set())
            if len(ss) > 1:
                raise FxError(f"{x['name']}: texture t{t} is sampled with {', '.join(f's{n}' for n in sorted(ss))} - "
                              f"MonoGame binds a texture to one sampler")
            s = next(iter(ss)) if ss else t
            sh["samplers"].append((t, s, x["name"], param_index[x["name"]]))

    w = _W()
    w.raw(MGFX)
    w.u8(version)
    w.u8(PROFILE_DX)
    key_pos = w.b.tell()
    w.i32(0)  # effect key, set below
    w.u8(len(cbuffers))
    for cb in cbuffers:
        w.string(cb["name"])
        w.i16(cb["size"])
        w.u8(len(cb["entries"]))
        for pi, off in cb["entries"]:
            w.u8(pi)
            w.u16(off)
    w.u8(len(shaders))
    for sh in shaders:
        w.u8(1 if sh["stage"] == "vertex" else 0)
        w.i32(len(sh["code"]))
        w.raw(sh["code"])
        w.u8(len(sh["samplers"]))
        for tslot, sslot, name, pi in sh["samplers"]:
            w.u8(0)          # Sampler2D
            w.u8(tslot)
            w.u8(sslot)
            w.u8(0)          # no sampler state: the device's SamplerStates[slot]
            w.string(name)
            w.u8(pi)
        w.u8(len(sh["cbs"]))
        for c in sh["cbs"]:
            w.u8(c)
        attrs = [a for a in sh["refl"]["inputs"] if sh["stage"] == "vertex" and not a["semantic"].upper().startswith("SV_")]
        w.u8(len(attrs))
        for a in attrs:
            w.string(a["semantic"])
            w.u8(_USAGE.get(a["semantic"].upper(), 2))
            w.u8(a["index"])
            w.i16(a["register"])
    w.u8(len(params))
    for p in params:
        if p["kind"] == "texture":
            w.u8(3); w.u8(7)                       # Object, Texture2D
            w.string(p["name"]); w.string(""); w.u8(0)
            w.u8(0); w.u8(0); w.u8(0); w.u8(0)     # rows, cols, no elements, no members
            continue
        rows, cols = p["rows"], p["cols"]
        w.u8(_D3D_CLASS[p["class"]]); w.u8(_D3D_TYPE[p["type"]])
        w.string(p["name"]); w.string(""); w.u8(0)
        w.u8(rows); w.u8(cols); w.u8(0); w.u8(0)
        n = rows * cols
        d = p["default"]
        # default values from the shader (a float4x4 register layout: 16-byte rows); enough for scalars and vectors
        for i in range(n):
            row, col = divmod(i, cols)
            off = row * 16 + col * 4
            chunk = d[off:off + 4] if off + 4 <= len(d) else b"\0\0\0\0"
            if p["type"] == 3:
                w.f32(struct.unpack("<f", chunk)[0])
            else:
                w.i32(struct.unpack("<i", chunk)[0])
    w.u8(len(techniques))
    for tech, ps in techniques.items():
        w.string(tech); w.u8(0)
        w.u8(len(ps))
        for name, vs, pix in ps:
            w.string(name); w.u8(0)
            w.u8(vs); w.u8(pix)
            w.u8(0); w.u8(0); w.u8(0)              # no blend / depth / rasterizer state
    data = bytearray(w.b.getvalue())
    struct.pack_into("<i", data, key_pos, int.from_bytes(hashlib.sha1(bytes(data)).digest()[:4], "little", signed=True))
    open(out_path, "wb").write(data)
    fx = parse(bytes(data))  # read back with the mirror of the game's reader
    if fx["trailing"]:
        raise FxError("written effect does not read back to its end")
    print(json.dumps({"out": out_path, "bytes": len(data), "shaders": [(s["stage"], s["entry"], len(s["code"])) for s in shaders],
                      "params": [p["name"] for p in params], "techniques": list(techniques)}, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------- CLI

def main(argv):
    ap = argparse.ArgumentParser(prog="rt fx", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("dump"); s.add_argument("file"); s.add_argument("--asm", action="store_true")
    s = sub.add_parser("build"); s.add_argument("src"); s.add_argument("-o", "--out", required=True)
    s.add_argument("--pass", dest="passes", action="append", required=True, help="TECH/PASS:ps=ENTRY[,vs=ENTRY]")
    s.add_argument("--version", type=int, default=8)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "dump":
            fx = parse(open(a.file, "rb").read(), a.asm)
            if a.asm:
                for sh in fx["shaders"]:
                    asm = sh.pop("asm")
                    print(f"==== {sh['stage']} shader\n{asm}")
            print(json.dumps(fx, ensure_ascii=False, indent=1))
            data = open(a.file, "rb").read()
            return 0 if not any(data[fx["end"]:]) else 3  # only zero padding may follow
        return build(a.src, a.out, a.passes, a.version)
    except (FxError, OSError) as e:
        print(f"rt fx: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
