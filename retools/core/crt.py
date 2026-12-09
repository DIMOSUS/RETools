"""The CRT functions a solution's C++ may call and the checkers know by name: their generic names, and a project's
own (rt.json "crt_aliases": linked; "crt_names": only known). rt vsproj links the C++ to the program's functions through
crt_alias_table; equiv_static and equiv_contract recognise them through crt_names."""
from retools.core import resources

# link symbols compiled C++ may reference -> the program's functions (FID / database names, the first found wins).
# A project whose database names a CRT function otherwise (its own allocator as operator new, a renamed _ftol) adds
# its names in rt.json "crt_aliases": {link symbol: [database names]}, tried after these (crt_alias_table)
CRT_ALIASES = {
    "_memset": ["_memset"], "_memcpy": ["_memcpy"], "_memmove": ["_memmove"], "_memcmp": ["_memcmp"],
    "_strlen": ["_strlen"],
    "__allmul": ["__allmul"], "__alldiv": ["__alldiv"], "__allrem": ["__allrem"], "__aulldiv": ["__aulldiv"],
    "__aullrem": ["__aullrem"], "__allshl": ["__allshl"], "__allshr": ["__allshr"], "__aullshr": ["__aullshr"],
    "__alldvrm": ["__alldvrm"], "__aulldvrm": ["__aulldvrm"],
    "__ftol2": ["__ftol2"], "__ftol2_sse": ["__ftol2_sse"],
    "__chkstk": ["__chkstk", "__alloca_probe"], "__alloca_probe": ["__alloca_probe"],
    "__CIpow": ["__CIpow"], "__CIacos": ["__CIacos"], "__CIasin": ["__CIasin"],
    # a C++ EH frame of the current cl (FuncInfo magic 0x19930522, as VS 2005's): a VS 2005 program's handler takes
    # it - libcmt's ___CxxFrameHandler3 and __InternalCxxFrameHandler of VS 2005 read the same FuncInfo; the vector iterators' count is unsigned in the current cl's names, int in VS 2005's
    "___CxxFrameHandler3": ["___CxxFrameHandler3", "FID_conflict:___CxxFrameHandler3"],
    "__CxxThrowException@8": ["__CxxThrowException@8", "_CxxThrowException"],
    "??_L@YGXPAXIIP6EX0@Z1@Z": ["`eh_vector_constructor_iterator'", "`eh vector constructor iterator'"],
    "??_M@YGXPAXIIP6EX0@Z@Z": ["`eh_vector_destructor_iterator'", "`eh vector destructor iterator'"],
    "___std_terminate": ["terminate", "?terminate@@YAXXZ"],
    "_malloc": ["_malloc"], "_free": ["_free"],
    # the global operator new / delete (a program with its own allocator names it in rt.json crt_aliases: a __cdecl
    # function; the current cl's sized delete and its __global_delete thunk pass an extra size the __cdecl callee
    # ignores; new[] / delete[] are the same functions in VS 2005's CRT
    "??2@YAPAXI@Z": ["??2@YAPAXI@Z"],
    "??_U@YAPAXI@Z": ["??_U@YAPAXI@Z", "??2@YAPAXI@Z"],
    # new (std::nothrow): the same function - it returns 0 when the memory runs out, it never throws
    "??2@YAPAXIABUnothrow_t@std@@@Z": ["??2@YAPAXI@Z"],
    "??_U@YAPAXIABUnothrow_t@std@@@Z": ["??_U@YAPAXI@Z", "??2@YAPAXI@Z"],
    "??2@YAPAXIABUnothrow_t@@@Z": ["??2@YAPAXI@Z"],  # a source's own nothrow_t, global
    "??_U@YAPAXIABUnothrow_t@@@Z": ["??_U@YAPAXI@Z", "??2@YAPAXI@Z"],
    "??3@YAXPAX@Z": ["??3@YAXPAX@Z"],
    "??3@YAXPAXI@Z": ["??3@YAXPAX@Z"],
    "??_V@YAXPAX@Z": ["??_V@YAXPAX@Z", "??3@YAXPAX@Z"],
    "??_V@YAXPAXI@Z": ["??_V@YAXPAX@Z", "??3@YAXPAX@Z"],
    "?__global_delete@@YAXPAXI@Z": ["??3@YAXPAX@Z"],
}


# CRT functions the checkers know by name and the link never takes (equiv_contract.only_crt); a project adds its own
# names in rt.json "crt_names" (the same shape as crt_aliases)
CRT_KNOWN = {
    "__invalid_parameter": ["__invalid_parameter", "_invalid_parameter"],
    "__set_invalid_parameter_handler": ["__set_invalid_parameter_handler", "_set_invalid_parameter_handler"],
}


def crt_names(project_dir, symbols):
    """the names of the CRT functions symbols: each symbol itself, its generic names and the project's own (its
    rt.json crt_aliases and crt_names, project_dir its folder or ProjectResources; journal_sha256 holds them) - for
    the checkers that know a CRT function by name"""
    cfg = resources.of(project_dir).config()
    table = crt_alias_table(cfg.get("crt_aliases"))
    for sym, names in list(CRT_KNOWN.items()) + list((cfg.get("crt_names") or {}).items()):
        table[sym] = table.get(sym, []) + list(names)
    return frozenset(symbols) | {n for s in symbols for n in table.get(s, [])}


def crt_alias_table(extra=None):
    """CRT_ALIASES with a project's own names (rt.json "crt_aliases": {link symbol: [database names]}) after each
    symbol's generic ones; a symbol only the project names is added"""
    out = {k: list(v) for k, v in CRT_ALIASES.items()}
    for sym, names in (extra or {}).items():
        out[sym] = out.get(sym, []) + [n for n in names if n not in out.get(sym, [])]
    return out
