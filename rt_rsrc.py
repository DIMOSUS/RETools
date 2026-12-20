r"""rt rsrc: the resources of a PE file (an exe or a DLL; default the project's binary) - list them, take out the
string tables for translation and put them back, extract icons, the version block and the rest as files.

    rt rsrc list [FILE]                          type, name, language, size of each resource
    rt rsrc strings [FILE] [-o strings.tsv]      every string of the string tables: id, language, text (\t \r \n \\
                                                 escaped); stdout without -o
    rt rsrc put-strings FILE TSV -o OUT [--lang 0x0419] [--force]
                                                 a copy of FILE with the TSV's strings put in: a string not in the TSV
                                                 keeps its text; a row's empty language column means the language the
                                                 string's block has (--lang for a block FILE does not have yet)
    rt rsrc extract [FILE] --out DIR [--codepage N]
                                                 icons (.ico), the version block, the strings (strings.tsv), manifests,
                                                 the rest as .bin, and resources.rc: ICON, VERSIONINFO, STRINGTABLE
                                                 for rc.exe, ASCII with \x escapes of the code page (default the
                                                 version block's translation when it is an ANSI one, else the
                                                 resources' language's: 1251 for Russian, 1252 for English)

Reading: retools/formats/rsrc.py (standard library). Writing: Windows' resource updater
(retools/platform/winres.py) on a copy; a file with data past its sections (an overlay) is refused without --force,
as the updater drops it."""
import collections
import sys
from pathlib import Path

from retools.formats import pe, rsrc


def load(path):
    data = Path(path).read_bytes()
    try:
        lay = pe.parse(data)
    except pe.PeError as e:
        raise ValueError(f"{path}: not a PE file ({e})") from e
    if not (lay.has_mz and lay.has_pe_signature):
        raise ValueError(f"{path}: not a PE file")
    return lay, data, rsrc.resources(lay, data)


def overlay(lay, data):
    """bytes past the sections' raw data, the certificate table aside (which lies there by design)"""
    end = max([s.raw_offset + s.raw_size for s in lay.sections if s.raw_size] + [lay.size_of_headers])
    cert_off, cert_size = lay.directory(4)  # the security directory holds a file offset, not an RVA
    tail = len(data) - end
    if cert_off >= end and cert_off + cert_size <= len(data):
        tail -= cert_size
    return max(tail, 0)


def lang_word(lang):
    return f"{lang:#06x}"


def read_tsv(path):
    """[(id, language or None, text)] of a strings TSV (a header line "id ..." and empty lines skipped)"""
    out = []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip() or line.lower().startswith("id\t"):
            continue
        p = line.split("\t", 2)
        if len(p) < 3:
            raise ValueError(f"{path}:{n}: id, language, text separated by tabs")
        try:
            sid = int(p[0], 0)
            lang = int(p[1], 16) if p[1].strip() else None
        except ValueError as e:
            raise ValueError(f"{path}:{n}: {e}") from e
        if not 0 <= sid <= 0xFFFF:
            raise ValueError(f"{path}:{n}: string id {sid} outside 0..65535")
        out.append((sid, lang, rsrc.unescape(p[2])))
    return out


def plan_strings(res, rows, default_lang=None):
    """{(block, language): [16 texts]} of the blocks the rows change, and counts {changed, same, added}"""
    blocks = rsrc.string_blocks(res)
    langs_of = collections.defaultdict(set)
    for b, lang in blocks:
        langs_of[b].add(lang)
    if default_lang is None:
        common = collections.Counter(lang for _, lang in blocks).most_common(1)
        default_lang = common[0][0] if common else None
    out, counts = {}, collections.Counter()
    for sid, lang, text in rows:
        b = sid // 16 + 1
        if lang is None:
            have = langs_of.get(b, set())
            if len(have) > 1:
                raise ValueError(f"string {sid}: its block is in languages {sorted(map(lang_word, have))} - "
                                 "give the language in the TSV")
            lang = next(iter(have)) if have else default_lang
            if lang is None:
                raise ValueError(f"string {sid}: no string table in the file - --lang")
        key = (b, lang)
        texts = out.get(key) or list(blocks.get(key, [""] * 16))
        old = texts[sid % 16]
        counts["added" if key not in blocks or not old else "same" if old == text else "changed"] += 1
        texts[sid % 16] = text
        out[key] = texts
    return {k: v for k, v in out.items() if v != blocks.get(k)}, counts


def name_part(x):
    return str(x) if isinstance(x, int) else "".join(c if c.isalnum() or c in "-_" else "_" for c in x)


def extract(res, out, codepage=None):
    """the files of rt rsrc extract into the folder out; returns their names"""
    out.mkdir(parents=True, exist_ok=True)
    written = []
    icons = {r.name: r.data for r in res if r.type == rsrc.RT_ICON}
    versions = [r for r in res if r.type == rsrc.RT_VERSION]
    infos = [rsrc.version_info(v.data) for v in versions]
    if codepage is None:  # a translation's code page when it is an ANSI one (1200 is UTF-16), else the language's
        ansi = [cp for i in infos for _, cp in i["translations"] if cp not in (0, 1200, 1201)]
        langs = collections.Counter(r.lang for r in res if r.lang)
        codepage = ansi[0] if ansi else rsrc.ansi_codepage(langs.most_common(1)[0][0]) if langs else 1252
    rc = ["// resources of the original, taken out by rt rsrc extract", "#include <winres.h>",
          f"#pragma code_page({codepage})", ""]
    for r in res:
        stem = f"{r.type_name}_{name_part(r.name)}_{r.lang:04x}"
        if r.type == rsrc.RT_GROUP_ICON:
            f = f"icon_{name_part(r.name)}_{r.lang:04x}.ico"
            (out / f).write_bytes(rsrc.build_ico(r.data, icons))
            rc += [f"LANGUAGE {r.lang & 0x3FF:#x}, {r.lang >> 10:#x}",
                   f'{r.name if isinstance(r.name, int) else r.name} ICON "{f}"', ""]
        elif r.type == rsrc.RT_MANIFEST:
            f = f"manifest_{name_part(r.name)}.xml"
            (out / f).write_bytes(r.data)
        elif r.type in (rsrc.RT_ICON, rsrc.RT_STRING, rsrc.RT_VERSION):
            continue  # in the .ico files, strings.tsv and the .rc
        else:
            f = f"{stem}.bin"
            (out / f).write_bytes(r.data)
        written.append(f)
    for v, info in zip(versions, infos):
        rc += [f"LANGUAGE {v.lang & 0x3FF:#x}, {v.lang >> 10:#x}", rsrc.version_rc(info, codepage)]
    table = rsrc.strings(res)
    if table:
        write_strings(table, out / "strings.tsv")
        written.append("strings.tsv")
        for lang in sorted({lang for _, lang, _ in table}):
            rc += [f"LANGUAGE {lang & 0x3FF:#x}, {lang >> 10:#x}", "STRINGTABLE", "BEGIN"]
            rc += [f'    {sid}, "{rsrc.rc_string(t, codepage)}"' for sid, lg, t in table if lg == lang]
            rc += ["END", ""]
    (out / "resources.rc").write_bytes("\r\n".join("\n".join(rc).split("\n")).encode("ascii"))
    written.append("resources.rc")
    return written


def write_strings(table, f):
    lines = ["id\tlanguage\ttext"] + [f"{sid}\t{lang:04x}\t{rsrc.escape(t)}" for sid, lang, t in table]
    text = "\n".join(lines) + "\n"
    if f is None:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)
    else:
        Path(f).write_text(text, encoding="utf-8")


def rsrc_cli(a, rt, cfg=None):
    path = a.file or (cfg and cfg.get("binary"))
    if not path:
        raise rt.RtError("rsrc: a file, or a project (-p) whose binary to read")
    try:
        lay, data, res = load(path)
        if a.action == "list":
            for r in res:
                print(f"{r.type_name:12} {str(r.name):24} {lang_word(r.lang)}  {len(r.data):8} bytes  rva {r.rva:#x}")
            print(f"{len(res)} resources", file=sys.stderr)
        elif a.action == "strings":
            table = rsrc.strings(res)
            write_strings(table, a.out)
            if a.out:
                print(f"{len(table)} strings -> {a.out}")
        elif a.action == "extract":
            if not a.out:
                raise rt.RtError("rsrc extract: --out DIR")
            files = extract(res, Path(a.out), a.codepage)
            print(f"{len(files)} files -> {a.out}")
        else:  # put-strings
            if not (a.tsv and a.out):
                raise rt.RtError("rsrc put-strings FILE TSV -o OUT")
            if Path(a.out).resolve() == Path(path).resolve():
                raise rt.RtError("rsrc put-strings: -o must be another file (the original stays as it is)")
            tail = overlay(lay, data)
            if tail and not a.force:
                raise rt.RtError(f"{path}: {tail} bytes past its sections (an overlay) that Windows' resource "
                                 "updater drops - --force to write anyway")
            blocks, counts = plan_strings(res, read_tsv(a.tsv), int(a.lang, 16) if a.lang else None)
            from retools.platform import winres
            winres.put_resources(path, a.out, [(rsrc.RT_STRING, b, lang, rsrc.encode_string_block(texts))
                                               for (b, lang), texts in sorted(blocks.items())])
            check = rsrc.string_blocks(load(a.out)[2])
            bad = [k for k, v in blocks.items() if check.get(k) != v]
            if bad:
                raise rt.RtError(f"{a.out}: blocks {bad} read back other than written")
            print(f"strings changed {counts['changed']}, added {counts['added']}, the same {counts['same']}; "
                  f"{len(blocks)} blocks written -> {a.out}")
    except (ValueError, OSError) as e:
        raise rt.RtError(str(e)) from e
    return 0
