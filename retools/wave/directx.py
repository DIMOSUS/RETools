"""The DirectX 8 SDK's COM interfaces for the calls a program makes through them: each slot's prototype from the SDK's
headers (interfaces: gen/com_interfaces.json) and which parameters are [out] (OUTS, from the SDK's documentation; outs:
the project's equiv_out.csv). Knowledge of the SDK, the same for every program."""
import csv
import json
import re
from collections import Counter
from pathlib import Path

from retools.core import resources
from retools.wave.config import WaveError

INTERFACES = {
    "D3D8.H": ["IDirect3D8", "IDirect3DDevice8", "IDirect3DSwapChain8", "IDirect3DResource8",
               "IDirect3DBaseTexture8", "IDirect3DTexture8", "IDirect3DCubeTexture8", "IDirect3DVolumeTexture8",
               "IDirect3DVertexBuffer8", "IDirect3DIndexBuffer8", "IDirect3DSurface8", "IDirect3DVolume8"],
    "DSOUND.H": ["IDirectSound", "IDirectSound8", "IDirectSoundBuffer", "IDirectSoundBuffer8",
                 "IDirectSound3DListener", "IDirectSound3DBuffer", "IDirectSoundNotify"],
    "DINPUT.H": ["IDirectInput8A", "IDirectInputDevice8A", "IDirectInputEffect"],
    "DDRAW.H": ["IDirectDraw", "IDirectDrawSurface", "IDirectDrawClipper", "IDirectDrawPalette"],
    "DPLAY8.H": ["IDirectPlay8Client"],
    "DPADDR.H": ["IDirectPlay8Address"],
}
SAME_TABLE = {"IDirectSound3DBuffer8": "IDirectSound3DBuffer", "IDirectSound3DListener8": "IDirectSound3DListener"}
RET = {"HRESULT": "long", "ULONG": "unsigned int", "UINT": "unsigned int", "DWORD": "unsigned int", "void": "void",
       "BOOL": "int", "float": "float", "HANDLE": "void *"}
HANDLES = {"REFIID", "REFGUID", "REFCLSID", "HWND", "HANDLE", "HMONITOR", "HDC", "HINSTANCE", "HEVENT"}

# (interface, method) -> {[out] parameter: the bytes the callee writes there at most; it reads none of them}
OUTS = {
    ("IDirect3DDevice8", "ValidateDevice"): {"pNumPasses": 4},
    ("IDirect3DDevice8", "EndStateBlock"): {"pToken": 4},
    ("IDirect3DDevice8", "CreateStateBlock"): {"pToken": 4},
    ("IDirect3DDevice8", "GetRenderState"): {"pValue": 4},
    ("IDirect3DDevice8", "GetTextureStageState"): {"pValue": 4},
    ("IDirect3DDevice8", "GetTransform"): {"pMatrix": 64},  # D3DMATRIX
    ("IDirect3DDevice8", "GetViewport"): {"pViewport": 24},  # D3DVIEWPORT8
    ("IDirect3DDevice8", "GetMaterial"): {"pMaterial": 68},  # D3DMATERIAL8
    ("IDirect3DDevice8", "GetDisplayMode"): {"pMode": 16},  # D3DDISPLAYMODE
    ("IDirect3DDevice8", "GetGammaRamp"): {"pRamp": 1536},  # D3DGAMMARAMP
    ("IDirect3DDevice8", "GetRenderTarget"): {"ppRenderTarget": 4},
    ("IDirect3DDevice8", "GetDepthStencilSurface"): {"ppZStencilSurface": 4},
    ("IDirect3DDevice8", "GetBackBuffer"): {"ppBackBuffer": 4},
    ("IDirect3DDevice8", "GetDirect3D"): {"ppD3D8": 4},
    ("IDirect3DDevice8", "GetTexture"): {"ppTexture": 4},
    ("IDirect3DDevice8", "CreateAdditionalSwapChain"): {"pSwapChain": 4},
    ("IDirect3DDevice8", "CreateVertexShader"): {"pHandle": 4},
    ("IDirect3DDevice8", "CreatePixelShader"): {"pHandle": 4},
    ("IDirect3D8", "GetAdapterDisplayMode"): {"pMode": 16},
    ("IDirect3D8", "EnumAdapterModes"): {"pMode": 16},
    ("IDirect3D8", "CreateDevice"): {"ppReturnedDeviceInterface": 4},
    ("IDirect3DTexture8", "GetSurfaceLevel"): {"ppSurfaceLevel": 4},
    ("IDirect3DTexture8", "GetLevelDesc"): {"pDesc": 32},  # D3DSURFACE_DESC
    ("IDirect3DTexture8", "LockRect"): {"pLockedRect": 8},  # D3DLOCKED_RECT
    ("IDirect3DCubeTexture8", "LockRect"): {"pLockedRect": 8},
    ("IDirect3DSurface8", "LockRect"): {"pLockedRect": 8},
    ("IDirect3DVertexBuffer8", "Lock"): {"ppbData": 4},
    ("IDirect3DIndexBuffer8", "Lock"): {"ppbData": 4},
    ("IDirectSound", "CreateSoundBuffer"): {"ppDSBuffer": 4},
    ("IDirectSoundBuffer", "GetCurrentPosition"): {"pdwCurrentPlayCursor": 4, "pdwCurrentWriteCursor": 4},
    ("IDirectSoundBuffer", "GetFrequency"): {"pdwFrequency": 4},
    ("IDirectSoundBuffer", "GetStatus"): {"pdwStatus": 4},
    ("IDirectSoundBuffer", "GetPan"): {"plPan": 4},
    ("IDirectSoundBuffer", "GetVolume"): {"plVolume": 4},
    ("IDirectSoundBuffer", "Lock"): {"ppvAudioPtr1": 4, "pdwAudioBytes1": 4, "ppvAudioPtr2": 4, "pdwAudioBytes2": 4},
}
SOURCE = "(DirectX SDK)"  # how a row of equiv_out.csv made here ends: the others are the project's own


def param_type(typ, array=None):
    """a parameter's type in the base types the database and the checker read"""
    stars = typ.count("*") + (1 if array else 0)
    base = re.sub(r"\b(CONST|const)\b", "", typ.replace("*", "")).strip()
    if stars or base.startswith(("LP", "PP", "PVOID")) or base in HANDLES:
        return "void *" if stars <= 1 else "void **"
    if base in ("float", "FLOAT", "D3DVALUE"):
        return "float"
    return "int" if base in ("BOOL", "INT", "int", "LONG", "long") else "unsigned int"


def interface(text, name):
    """{"+0x<slot offset>": {"name", "prototype", "words"}} of DECLARE_INTERFACE_(name, ...) in an SDK header, None
    without it. The SDK repeats every inherited method, so a slot's offset is its index times 4; words: the stack words
    a call pushes, This included"""
    m = re.search(r"DECLARE_INTERFACE_\(\s*" + name + r"\s*,[^)]*\)\s*\{(.*?)\n\};", text, re.S)
    if m is None:
        return None
    slots = {}
    for n, sm in enumerate(re.finditer(r"STDMETHOD(?:_\((\w+),\s*(\w+)\)|\((\w+)\))\s*\((.*?)\)\s*PURE;",
                                       m.group(1), re.S)):
        ret, meth = RET.get(sm.group(1), "long"), sm.group(2) or sm.group(3)
        params = ["void *This"]
        raw = re.sub(r"\bTHIS_?\b", "", sm.group(4)).strip().strip(",")
        for i, p in enumerate(x.strip() for x in raw.split(",") if x.strip()):
            pm = re.match(r"(.*?[\s*])(\w+)\s*(\[\s*\w*\s*\])?$", p)
            if pm is None or not pm.group(1).strip() or pm.group(2) in ("DWORD", "UINT", "BOOL", "LONG", "float"):
                typ, pname, arr = p, f"arg{i}", None
            else:
                typ, pname, arr = pm.group(1).strip(), pm.group(2), pm.group(3)
            params.append(f"{param_type(typ, arr)} {pname}".replace("* ", "*"))
        slots[f"+0x{4 * n:x}"] = {"name": meth, "prototype": f"{ret} __stdcall {meth}({', '.join(params)})",
                                  "words": len(params)}
    return slots


def table(cfg):
    """gen/com_interfaces.json, {} without it"""
    p = cfg.gen / "com_interfaces.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def interfaces(cfg):
    """gen/com_interfaces.json from the SDK's headers (rt.json wave.com.sdk)"""
    if not cfg.com.get("sdk"):
        raise WaveError("rt.json wave.com.sdk is not set: the folder of the DirectX 8 headers")
    out = {}
    for header, names in INTERFACES.items():
        p = Path(cfg.com["sdk"]) / header
        if not p.exists():
            print(f"no {p}: {', '.join(names)} left out")
            continue
        text = p.read_text(encoding="latin-1")
        for name in names:
            slots = interface(text, name)
            if slots is None:
                raise WaveError(f"{p}: no DECLARE_INTERFACE_({name}, ...)")
            out[name] = slots
    out |= {k: out[v] for k, v in SAME_TABLE.items() if v in out}
    (cfg.gen / "com_interfaces.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    for k, v in out.items():
        print(f"{k:28} {len(v):3} slots")


def wrappers(ifaces, own=None):
    """{the solution's class: the SDK's interface}: a class named as the interface without its I and version
    (Direct3DTexture: IDirect3DTexture8; the highest version wins), the interface's own name, and the project's"""
    out = {}
    for i in sorted(ifaces, key=lambda i: (bool(re.search(r"8A?$", i)), i)):
        out[re.sub(r"(8A?|A)$", "", i[1:])] = i
    return out | {i: i for i in ifaces} | dict(own or {})


def shape(prototype):
    """a prototype without its function's name and with its spacing made one"""
    t = re.sub(r"\s+", " ", re.sub(r"\s*\*\s*", " *", prototype.strip()))
    return re.sub(r"(__\w+) [^\s(]+\(", r"\1 F(", t, count=1)


def out_rows(ifaces, callsites):
    """([(call site, parameter, bytes, why)], Counter of methods) of the call sites [(address, prototype)] whose
    prototype is a slot's of methods that all have the same [out] parameters: two methods of one prototype and
    structures of different sizes give neither"""
    by_shape = {}
    for iface, slots in ifaces.items():
        for s in slots.values():
            outs = OUTS.get((iface, s["name"])) or ({"ppvObj": 4} if s["name"] == "QueryInterface" else None)
            by_shape.setdefault(shape(s["prototype"]), []).append((f"{iface}::{s['name']}", outs))
    out, seen = [], Counter()
    for at, proto in callsites:
        found = by_shape.get(shape(proto))
        if not found or found[0][1] is None or any(o != found[0][1] for _, o in found):
            continue
        methods = " / ".join(sorted({m for m, _ in found}))
        seen[methods] += 1
        out += [(at, p, n, f"[out] of {methods} {SOURCE}") for p, n in found[0][1].items()]
    return out, seen


def outs(cfg, apply=False):
    """the project's equiv_out.csv rows for the original's COM call sites: what a caller's stack object held before
    the call is no input of an [out] parameter. Without one the original that passes a dead argument slot differs from
    a replacement that passes a fresh local. Rows this did not make are kept"""
    ifaces = table(cfg)
    if not ifaces:
        print("no gen/com_interfaces.json: no [out] parameters (rt wave com interfaces)")
        return
    res = resources.of_config(cfg.cfg, cfg.project_dir)
    sites, dest = res.path("callsites"), res.path("outs")
    calls = []
    if sites.exists():
        with open(sites, encoding="utf-8", newline="") as f:
            calls = [(r[0], r[1]) for r in csv.reader(ln for ln in f if not ln.startswith("#"))
                     if len(r) > 1 and r[1] and r[0].startswith("0x")]
    made, seen = out_rows(ifaces, calls)
    for m, k in seen.most_common():
        print(f"{k:4d}  {m}")
    print(f"{len(made)} rows for {sum(seen.values())} call sites")
    if not apply:
        return
    own = []
    if dest.exists():
        with open(dest, encoding="utf-8", newline="") as f:
            own = [r for r in csv.reader(ln for ln in f if not ln.startswith("#"))
                   if r and r[0] != "address" and not r[-1].endswith(SOURCE)]
    said = {(r[0].lower(), r[1]) for r in own}  # the project's word on a parameter wins
    made = [r for r in made if (r[0].lower(), r[1]) not in said]
    with open(dest, "w", encoding="utf-8", newline="") as f:
        f.write("# equiv_static (out_params): pointer parameters whose bytes the callee does not read - it may write\n"
                f"# them. A claim like a prototype; the rows ending {SOURCE} are written by rt wave com outs.\n")
        csv.writer(f, lineterminator="\n").writerows([["address", "pointer", "bytes", "why"], *own, *made])
    print("written", dest)
