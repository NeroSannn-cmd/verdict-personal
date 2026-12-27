"""Small synthetic PDFs, built byte by byte so that each object can be placed."""

from __future__ import annotations

import zlib

CATALOG = b"<</Type/Catalog/Pages 2 0 R%s>>"
PAGES = b"<</Type/Pages/Kids[]/Count 0>>"


def table_pdf(objects: dict[int, bytes], header: bytes = b"%PDF-1.7\n") -> bytes:
    """A PDF with a cross-reference table."""
    out = bytearray(header)
    offsets = {}
    for number, body in objects.items():
        offsets[number] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    start, size = len(out), max(objects) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    out += b"".join(
        b"%010d 00000 n \n" % offsets[n] if n in offsets else b"0000000000 00000 f \n"
        for n in range(1, size)
    )
    out += b"trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (size, start)
    return bytes(out)


def stream(body: bytes, extra: bytes = b"") -> bytes:
    return b"<<%s/Length %d>>\nstream\n%s\nendstream" % (extra, len(body), body)


def objstm_pdf(objects: list[bytes], filters: bytes = b"/FlateDecode", broken=False) -> bytes:
    """A PDF whose objects 1..n sit inside one compressed object stream."""
    body = b""
    head = []
    for number, obj in enumerate(objects, 1):
        head.append(b"%d %d" % (number, len(body)))
        body += obj + b"\n"
    index = b" ".join(head) + b" "
    packed = zlib.compress(index + body)
    if broken:
        packed = packed[:2] + b"\xff" * (len(packed) - 2)
    holder, xref = len(objects) + 1, len(objects) + 2
    out = b"%PDF-1.7\n"
    at_holder = len(out)
    extra = b"/Type/ObjStm/N %d/First %d/Filter%s" % (len(objects), len(index), filters)
    out += b"%d 0 obj\n%s\nendobj\n" % (holder, stream(packed, extra))
    at_xref = len(out)

    def entry(kind: int, first: int, second: int) -> bytes:
        return bytes([kind]) + first.to_bytes(4, "big") + bytes([second])

    entries = entry(0, 0, 0)
    entries += b"".join(entry(2, holder, i) for i in range(len(objects)))
    entries += entry(1, at_holder, 0) + entry(1, at_xref, 0)
    extra = b"/Type/XRef/Size %d/W[1 4 1]/Root 1 0 R" % (xref + 1)
    out += b"%d 0 obj\n%s\nendobj\n" % (xref, stream(entries, extra))
    return out + b"startxref\n%d\n%%%%EOF\n" % at_xref
