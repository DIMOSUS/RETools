"""COFF archives (.lib): their object members by name.

Standard library only."""

MAGIC = b"!<arch>\n"


def members(data):
    """[(member name, its bytes)] of a COFF archive, the linker members (/ and //) left out; a member named by an offset
    into the long names (/123) gets that name. ValueError when data is no archive"""
    if data[:8] != MAGIC:
        raise ValueError("not a COFF archive (no !<arch> signature)")
    pos, longnames, out = 8, b"", []
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].rstrip(b" ")
        try:
            size = int(hdr[48:58].strip())
        except ValueError as e:
            raise ValueError(f"a member header at {pos:#x} has no size") from e
        body = data[pos + 60:pos + 60 + size]
        if name == b"//":
            longnames = body
        elif name != b"/":
            if name.startswith(b"/") and name[1:].isdigit():
                off = int(name[1:])
                end = longnames.find(b"\0", off)
                name = longnames[off:end if end >= 0 else None]
            out.append((name.rstrip(b"/").decode("latin-1"), body))
        pos += 60 + size + (size & 1)
    return out
