"""Small synthetic Office packages."""

from __future__ import annotations

import io
import zipfile

TYPES = (
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="xml" ContentType="application/xml"/></Types>'
)
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def package(parts: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", parts.pop("[Content_Types].xml", TYPES))
        for name, body in parts.items():
            zf.writestr(name, body)
    return buf.getvalue()


def docx(body: str = "<w:p><w:r><w:t>words</w:t></w:r></w:p>", **extra: str | bytes) -> bytes:
    xml = f'<w:document xmlns:w="{W}"><w:body>{body}</w:body></w:document>'
    parts = {"word/document.xml": xml}
    parts.update({name.replace("__", "/"): value for name, value in extra.items()})
    return package(parts)


WORKBOOK = "<workbook><sheets/></workbook>"


def xlsx(formula: str, **extra: str | bytes) -> bytes:
    """A workbook with one cell holding ``formula``."""
    quoted = formula.replace("&", "&amp;").replace("<", "&lt;")
    sheet = f"<worksheet><sheetData><row><c><f>{quoted}</f></c></row></sheetData></worksheet>"
    return package({"xl/workbook.xml": WORKBOOK, "xl/worksheets/sheet1.xml": sheet, **extra})


def field(*instruction: str) -> str:
    """A complex field, its instruction split over one run for each string."""
    mark = '<w:r><w:fldChar w:fldCharType="{}"/></w:r>'
    runs = "".join(f"<w:r><w:instrText>{part}</w:instrText></w:r>" for part in instruction)
    return (
        f"<w:p>{mark.format('begin')}{runs}{mark.format('separate')}"
        f"<w:r><w:t>1</w:t></w:r>{mark.format('end')}</w:p>"
    )
