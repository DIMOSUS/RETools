"""retools.formats.rsrc and rt rsrc on an image made here with a resource directory of its own: the tree, string
tables (the TSV and its escapes), an icon group into an .ico, the version block and its .rc, the code page of a
language; put-strings through Windows' resource updater on a copy, read back - a string not in the TSV keeps its
text, a block in a new language is added - and its refusals (an overlay, a block in two languages).

    .venv\\Scripts\\python.exe tests\\rsrc_test.py
"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import pe_fixture  # noqa: E402
import rt  # noqa: E402
import rt_rsrc  # noqa: E402
from retools.formats import pe, rsrc  # noqa: E402

RSRC_RVA = pe_fixture.section_rva(1)


def directory(rva, items):
    """the bytes of a resource section at rva: items [(type, name, language, data)], IDs only"""
    tree = {}
    for t, n, lang, data in items:
        tree.setdefault(t, {}).setdefault(n, {})[lang] = data
    dirs, leaves, blobs = bytearray(), bytearray(), bytearray()
    # layout: all directories first (each 16 + 8 per entry, breadth first), then the leaves (16 each), then the data

    def size(d):
        return 16 + 8 * len(d)
    order, off = [("root", tree)], 0
    for t in sorted(tree):
        order.append((("t", t), tree[t]))
    for t in sorted(tree):
        for n in sorted(tree[t]):
            order.append((("n", t, n), tree[t][n]))
    offsets = {}
    for key, d in order:
        offsets[key] = off
        off += size(d)
    leaf_at = off
    nleaves = sum(len(tree[t][n]) for t in tree for n in tree[t])
    data_at = leaf_at + 16 * nleaves
    leaf_no = 0
    for key, d in order:
        dirs += struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(d))
        for k in sorted(d):
            if key == "root":
                target = 0x80000000 | offsets[("t", k)]
            elif key[0] == "t":
                target = 0x80000000 | offsets[("n", key[1], k)]
            else:
                target = leaf_at + 16 * leaf_no
                body = d[k]
                leaves += struct.pack("<IIII", rva + data_at + len(blobs), len(body), 0, 0)
                blobs += body + b"\0" * (-len(body) % 4)
                leaf_no += 1
            dirs += struct.pack("<II", k, target)
    return bytes(dirs + leaves + blobs)


def version_block(strings, translation):
    """a VS_VERSIONINFO with a StringFileInfo table "041904e3" and a Translation"""
    def node(key, value, typ, kids=b""):
        k = key.encode("utf-16-le") + b"\0\0"
        head = 6 + len(k)
        pad = b"\0" * (-head % 4)
        val = value + b"\0" * (-len(value) % 4)
        body = k + pad + val + kids
        vlen = len(value) // 2 if typ else len(value)
        return struct.pack("<HHH", 6 + len(body), vlen, typ) + body
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x10000, 0x10002, 0x30004, 0x10002, 0x30004, 0x3F, 0, 0x40004, 1, 0, 0, 0)
    table = b"".join(node(k, (v + "\0").encode("utf-16-le"), 1) for k, v in strings.items())
    sfi = node("StringFileInfo", b"", 1, node("041904e3", b"", 1, table))
    vfi = node("VarFileInfo", b"", 1, node("Translation", struct.pack("<HH", *translation), 0))
    return node("VS_VERSION_INFO", fixed, 0, sfi + vfi)


ICON_IMAGE = b"\x28\0\0\0" + b"I" * 36
GROUP = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHIH", 16, 16, 0, 0, 1, 32, len(ICON_IMAGE), 7)


def image(overlay=b"", two_langs=False):
    block1 = rsrc.encode_string_block(["English", "Arial\\ttf", ""] + [""] * 12 + ["line one\nline two"])
    items = [(rsrc.RT_STRING, 1, 0x0409, block1), (rsrc.RT_ICON, 7, 0x0419, ICON_IMAGE),
             (rsrc.RT_GROUP_ICON, 140, 0x0419, GROUP),
             (rsrc.RT_VERSION, 1, 0x0419, version_block({"FileDescription": "Игра", "FileVersion": "1.2"},
                                                        (0x0419, 1200)))]
    if two_langs:
        items.append((rsrc.RT_STRING, 1, 0x0419, rsrc.encode_string_block(["Русский"] + [""] * 15)))
    body = directory(RSRC_RVA, items)
    img = pe_fixture.pe32({".text": (b"\xc3", 0x60000020), ".rsrc": (body, 0x40000040)}, entry=".text",
                          directories={2: (RSRC_RVA, len(body))})
    return img + overlay


class Reading(unittest.TestCase):
    def setUp(self):
        self.data = image()
        self.res = rsrc.resources(pe.parse(self.data), self.data)

    def test_tree(self):
        self.assertEqual([(r.type_name, r.name, r.lang) for r in self.res],
                         [("ICON", 7, 0x0419), ("STRING", 1, 0x0409), ("GROUP_ICON", 140, 0x0419),
                          ("VERSION", 1, 0x0419)])  # by type ID, as the directory sorts them

    def test_strings_and_their_escapes(self):
        table = rsrc.strings(self.res)
        self.assertEqual(table, [(0, 0x0409, "English"), (1, 0x0409, "Arial\\ttf"), (15, 0x0409, "line one\nline two")])
        for _, _, t in table:
            self.assertEqual(rsrc.unescape(rsrc.escape(t)), t)
        self.assertEqual(rsrc.escape("Arial\\ttf"), "Arial\\\\ttf")

    def test_icon_version_rc(self):
        ico = rsrc.build_ico(GROUP, {7: ICON_IMAGE})
        self.assertEqual(struct.unpack_from("<HHH", ico), (0, 1, 1))
        self.assertEqual(ico[22:], ICON_IMAGE)
        self.assertEqual(struct.unpack_from("<I", ico, 18)[0], 22)  # the image's offset
        info = rsrc.version_info(self.res[3].data)
        self.assertEqual((info["file_version"], info["product_version"]), ("1.2.3.4", "1.2.3.4"))
        self.assertEqual(info["strings"], {"041904e3": {"FileDescription": "Игра", "FileVersion": "1.2"}})
        self.assertEqual(info["translations"], [(0x0419, 1200)])
        rc = rsrc.version_rc(info, 1251)
        self.assertIn('VALUE "FileDescription", "\\xc8\\xe3\\xf0\\xe0\\0"', rc)
        self.assertIn('VALUE "Translation", 0x0419, 0x04b0', rc)

    def test_extract_takes_the_language_code_page_over_unicode(self):
        with tempfile.TemporaryDirectory() as td:
            files = rt_rsrc.extract(self.res, Path(td))
            self.assertEqual(sorted(files), ["icon_140_0419.ico", "resources.rc", "strings.tsv"])
            rc = (Path(td) / "resources.rc").read_bytes().decode("ascii")
            self.assertIn("#pragma code_page(1251)", rc)  # the translation says 1200 (UTF-16): Russian's ANSI one
            self.assertIn('140 ICON "icon_140_0419.ico"', rc)
            self.assertIn('    15, "line one\\x0aline two"', rc)

    def test_a_broken_version_block_ends(self):
        import threading
        zero_child = bytearray(version_block({}, (0x0419, 1200)) + b"\0" * 12)
        struct.pack_into("<H", zero_child, 0, len(zero_child))  # the root covers the zeros: a child of length 0
        cases = {"a key without its NUL": b"\x10\x00\x00\x00\x00\x00" + "AB".encode("utf-16-le"),
                 "a child of length 0": bytes(zero_child)}
        for what, body in cases.items():
            with self.subTest(what):
                got = []

                def run():
                    try:
                        got.append(rsrc.version_tree(body))
                    except rsrc.ResourceError as e:
                        got.append(e)
                t = threading.Thread(target=run, daemon=True)
                t.start()
                t.join(5)
                self.assertFalse(t.is_alive(), f"{what}: version_tree did not end")

    def test_extract_keeps_names_inside_and_apart(self):
        res = [rsrc.Resource("..\\..\\ESCAPED", 1, 0x0409, 0, b"x"), rsrc.Resource("a:b*c", 1, 0x0409, 0, b"y"),
               rsrc.Resource(rsrc.RT_MANIFEST, 1, 0x0409, 0, b"<en/>"),
               rsrc.Resource(rsrc.RT_MANIFEST, 1, 0x0419, 0, b"<ru/>"),
               rsrc.Resource(rsrc.RT_VERSION, 1, 0x0409, 0, b"\x10\x00\x00\x00\x00\x00AB")]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "a" / "b"
            warned = []
            files = rt_rsrc.extract(res, out, warn=warned.append)
            on_disk = {p.relative_to(Path(td)).as_posix() for p in Path(td).rglob("*") if p.is_file()}
            self.assertTrue(all(f.startswith("a/b/") for f in on_disk), on_disk)  # nothing outside --out
            self.assertEqual({(out / f).read_bytes() for f in files if f.startswith("manifest_")}, {b"<en/>", b"<ru/>"})
            self.assertTrue(any("version block" in w for w in warned))  # broken: written as it is, not fatal

    def test_icon_groups_the_rc_cannot_name(self):
        icon = rsrc.Resource(rsrc.RT_ICON, 7, 0x0419, 0, ICON_IMAGE)
        for name in ("ИКОНКА", "APP.ICO", "101", "L." * 150):
            with self.subTest(name=name[:12]), tempfile.TemporaryDirectory() as td:
                warned = []
                group = rsrc.Resource(rsrc.RT_GROUP_ICON, name, 0x0419, 0, GROUP)
                files = rt_rsrc.extract([icon, group], Path(td), warn=warned.append)
                self.assertIn("resources.rc", files)  # the .rc is written (ASCII), the icon is there
                self.assertTrue(any(f.endswith(".ico") for f in files))
                self.assertTrue(any("left out of the .rc" in w for w in warned))
        with tempfile.TemporaryDirectory() as td:
            rt_rsrc.extract([icon, rsrc.Resource(rsrc.RT_GROUP_ICON, "MAIN_ICON", 0x0419, 0, GROUP)], Path(td))
            self.assertIn('MAIN_ICON ICON "icon_MAIN_ICON_0419.ico"', (Path(td) / "resources.rc").read_text("ascii"))

    def test_code_pages(self):
        self.assertEqual([rsrc.ansi_codepage(x) for x in (0x0419, 0x0409, 0x0415, 0x0411, 0x0404, 0x0804)],
                         [1251, 1252, 1250, 932, 950, 936])


@unittest.skipUnless(sys.platform == "win32", "Windows' resource updater")
class Writing(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def run_put(self, img, tsv, *extra):
        src, t, out = self.tmp / "game.dll", self.tmp / "s.tsv", self.tmp / "out.dll"
        src.write_bytes(img)
        t.write_text(tsv, encoding="utf-8")
        return rt.main(["rsrc", "put-strings", str(src), str(t), "-o", str(out), *extra]), out

    def test_put_strings_keeps_the_rest(self):
        code, out = self.run_put(image(), "id\tlanguage\ttext\n0\t\tРусский\n40\t0419\tновая\\nстрока\n")
        self.assertEqual(code, 0)
        data = out.read_bytes()
        table = rsrc.strings(rsrc.resources(pe.parse(data), data))
        self.assertEqual(table, [(0, 0x0409, "Русский"), (1, 0x0409, "Arial\\ttf"), (15, 0x0409, "line one\nline two"),
                                 (40, 0x0419, "новая\nстрока")])
        kinds = {r.type for r in rsrc.resources(pe.parse(data), data)}
        self.assertIn(rsrc.RT_VERSION, kinds)  # the other resources stay

    def test_refusals(self):
        code, out = self.run_put(image(overlay=b"OVERLAY!" * 8), "0\t\tx\n")
        self.assertEqual(code, 1)
        self.assertFalse(out.exists())
        code, _ = self.run_put(image(two_langs=True), "0\t\tx\n")
        self.assertEqual(code, 1)
        code, _ = self.run_put(image(two_langs=True), "0\t0419\tx\n")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
