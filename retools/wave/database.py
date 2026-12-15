"""What a wave writes into the database, by the dispatcher only: the prototypes its functions get before the writers
start, and the names its admitted functions were given. Both go through the bridge and its journals (rt undo)."""
import re

from retools.wave import registry
from retools.wave.config import rows
from retools.wave.image import Image, hints

PROTO = re.compile(r"^(?P<ret>.+?)\s+(?P<conv>__\w+)\s+(?P<name>[\w:]+)\((?P<params>.*)\)$")
CPP_NAME = re.compile(r"(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*")


def eax_unread(eax):
    """every caller seen and none reads EAX (an unclear caller keeps the suggestion: the writer decides)"""
    eax = eax or {}
    return eax.get("used") == 0 and eax.get("unclear") == 0 and (eax.get("unused") or 0) > 0


def corrected(suggested, floats, st0, unread):
    """rt abi's suggestion with the code's own hints: float or double for an argument an x87 instruction reads, void
    for a result no caller reads. A value left in ST0 only keeps the result: such a hint is often wrong, and a float10
    return gets a hidden storage pointer that breaks the stack count"""
    m = PROTO.match(suggested or "")
    if not m:
        return suggested
    out = []
    for p in (p.strip() for p in m["params"].split(",") if p.strip()):
        name = p.split()[-1].lstrip("*")
        out.append(f"{floats[name]} {name}" if name in floats else p)
    return f"{'void' if unread and not st0 else m['ret']} {m['conv']} {m['name']}({', '.join(out)})"


def prototypes(cfg, wave, apply=False):
    """a prototype for each function of the wave whose database signature is still the default. The checker reads the
    argument layout and the result from it, and compares a callee's arguments only when the callee has one"""
    b, img = cfg.bridge(), Image(cfg.binary)
    sizes = {int(e[0], 16): int(e[1]) for e in b.call("funclist")}
    for bf in sorted(cfg.have_wave(wave).glob("batch_*.jsonl")):
        for row in rows(bf):
            ea = int(row["addr"], 16)
            abi = b.call("abi", at=hex(ea))
            if abi.get("signature_source") != "DEFAULT":
                print(f"0x{ea:08x} kept     {abi.get('signature')}")
                continue
            floats, st0 = hints(img, ea, sizes.get(ea, 0))
            new = corrected(abi.get("suggested"), floats, st0, eax_unread(abi.get("eax_after_call")))
            if not new:
                print(f"0x{ea:08x} no suggestion")
                continue
            status = "proposed"
            if apply:
                try:
                    b.call("signature", at=f"0x{ea:08x}", prototype=new)
                    status = "set"
                except cfg.rt.RtError as e:
                    status = f"FAILED ({str(e)[:120]})"
            print(f"0x{ea:08x} {status:8} {new}")


def names(cfg, wave, apply=False):
    """the C++ names of the wave's recorded functions (its reports' "name") where the database still has Ghidra's
    default, or the same name without its namespaces; any other name there is listed and left to the dispatcher.
    gen/'s header shows them after the next rt vsproj; the sources do not depend on that"""
    b = cfg.bridge()
    said = {int(r["addr"], 16): cfg.bare(r["name"].strip()) for p in sorted(cfg.have_wave(wave).glob("report_*.jsonl"))
            for r in rows(p) if (r.get("name") or "").strip()}
    recorded = registry.recorded_sources(cfg)
    todo, kept = [], []
    for ea, name in sorted(said.items()):
        if ea not in recorded:
            continue
        if not CPP_NAME.fullmatch(name):
            kept.append(f"0x{ea:08x}: {name!r} is not a C++ name")
            continue
        have = ((b.call("resolve", at=hex(ea)).get("function") or {}).get("name") or "")
        if have == name:
            continue
        if not re.fullmatch(r"FUN_[0-9a-f]{8}", have) and have.split("::")[-1] != name.split("::")[-1]:
            kept.append(f"0x{ea:08x}: the database says {have}, the wave {name}")
            continue
        todo.append((ea, have, name))
    failed = 0
    for ea, have, name in todo:
        print(f"0x{ea:08x}  {have} -> {name}")
        if apply:
            try:
                b.call("rename", at=f"0x{ea:08x}", name=name, comment=f"Reconstructed: {recorded[ea]}", kind="auto",
                       dry=None)
            except cfg.rt.RtError as e:
                failed += 1
                print(f"  failed: {str(e)[-300:]}")
    for k in kept:
        print(f"left: {k}")
    done = f" applied, {failed} failed" if failed else " applied"
    print(f"{len(todo)} rename(s)" + (done if apply else " (print only; --apply to write)"))
