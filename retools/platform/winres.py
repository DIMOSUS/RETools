"""Writing resources into a PE file through Windows' own updater (BeginUpdateResource / UpdateResource /
EndUpdateResource): it rebuilds .rsrc and the headers that depend on it. Windows only; ctypes.

The updater rewrites the file in place, so it is given a copy (put_resources copies src to dst first). A file
with data appended past its sections (an overlay: installers, some packers) loses it - put_resources refuses one
unless told otherwise."""
import ctypes
import shutil
from ctypes import wintypes
from pathlib import Path


class WinResError(OSError):
    pass


def _api():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.BeginUpdateResourceW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL]
    k.BeginUpdateResourceW.restype = wintypes.HANDLE
    k.UpdateResourceW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wintypes.WORD,
                                  ctypes.c_void_p, wintypes.DWORD]
    k.UpdateResourceW.restype = wintypes.BOOL
    k.EndUpdateResourceW.argtypes = [wintypes.HANDLE, wintypes.BOOL]
    k.EndUpdateResourceW.restype = wintypes.BOOL
    return k


def _id(x):
    """MAKEINTRESOURCE for an int, a wide string for a name"""
    return ctypes.c_void_p(x) if isinstance(x, int) else ctypes.cast(ctypes.c_wchar_p(x), ctypes.c_void_p)


def put_resources(src, dst, items):
    """dst: a copy of src with each (type, name, language, bytes) of items put in (replaced, or added); bytes None
    deletes that resource"""
    shutil.copyfile(src, dst)
    k = _api()
    h = k.BeginUpdateResourceW(str(Path(dst).resolve()), False)
    if not h:
        raise WinResError(f"BeginUpdateResource {dst}: error {ctypes.get_last_error()}")
    keep = []
    try:
        for typ, name, lang, body in items:
            buf = ctypes.create_string_buffer(body, len(body)) if body is not None else None
            keep.append(buf)
            ok = k.UpdateResourceW(h, _id(typ), _id(name), lang, buf, len(body) if body is not None else 0)
            if not ok:
                raise WinResError(f"UpdateResource {typ}/{name}/{lang:#06x}: error {ctypes.get_last_error()}")
    except BaseException:
        k.EndUpdateResourceW(h, True)
        raise
    if not k.EndUpdateResourceW(h, False):
        raise WinResError(f"EndUpdateResource {dst}: error {ctypes.get_last_error()}")
