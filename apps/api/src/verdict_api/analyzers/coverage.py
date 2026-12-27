"""What of a file was checked, and so whether it may be called clean.

``complete`` is False unless this module can say what was read. A format, a
part or a field that nobody thought of is therefore never clean: it is not on a
list here. Nothing in this module decides that a file is bad.
"""

from __future__ import annotations

import io
import re
import zipfile
from xml.parsers import expat

from verdict_api.schemas.analysis import Coverage, FileType, OleInfo, PdfInfo, PeInfo

# Characters of a text file that are sent to the model. A longer one is cut.
TEXT_BUDGET = 24_000

# The errors that leave nothing of the file unread: a list in the report was
# capped, a signature was not checked (which grants no trust), or exports (not
# used as evidence) did not parse. Every other error means evidence may be
# missing. A new error is therefore counted until it is listed here.
_NOTHING_UNREAD = (
    "strings: list cut", "office.rels: more than", "office.rels: a long external target",
    "pdf.page_count_capped", "pe.exports:", "pe.signed:", "pe.verify:",
)

_TEXT_SUFFIXES = (".txt", ".md", ".log")
_STRAY_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")

# Parts an Office package may hold and still be read in full here.
_XML_SUFFIXES = (".xml", ".rels", ".vml")
# SVG is not among them: it can hold script.
_PICTURE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".emf", ".wmf", ".tif",
                     ".tiff")
_MAIN_PARTS = {
    "word/document.xml": "document",
    "xl/workbook.xml": "workbook",
    "ppt/presentation.xml": "presentation",
}
# The root elements of the parts that hold a document's content and looks. A
# part of any other kind, such as a data connection, is not on the list. The
# root says what a part is, whatever it is called.
_PART_ROOTS = frozenset({
    "Types", "Relationships", "Properties", "coreProperties", "datastoreItem",
    "labelList", "theme", "themeOverride", "wsDr", "drawing", "chartSpace",
    "chartStyle", "colorStyle", "userShapes", "dataModel", "layoutDef", "styleDef",
    "colorsDef", "xml",
    # Word
    "document", "styles", "settings", "webSettings", "fonts", "numbering",
    "footnotes", "endnotes", "comments", "commentsEx", "commentsIds",
    "commentsExtensible", "people", "hdr", "ftr", "glossaryDocument",
    # Excel
    "workbook", "worksheet", "chartsheet", "styleSheet", "sst", "calcChain",
    "metadata", "table", "pivotTableDefinition", "pivotCacheDefinition",
    "pivotCacheRecords", "personList", "ThreadedComments",
    # PowerPoint
    "presentation", "sld", "sldLayout", "sldMaster", "notes", "notesMaster",
    "handoutMaster", "presentationPr", "viewPr", "tblStyleLst", "cmAuthorLst",
    "cmLst", "authorLst",
})
# Data an add-in keeps with a document, of any shape.
_CUSTOM_PART_RE = re.compile(r"customxml/item[0-9]*\.xml")
_WORD_NAMESPACES = (
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://purl.oclc.org/ooxml/wordprocessingml/main",
)
_FIELD_ELEMENTS = frozenset({"fldSimple", "fldChar", "instrText", "delInstrText"})
_FIELD_ATTRIBUTES = frozenset({"instr", "fldCharType"})
# Content types that can run whatever their part is called.
_ACTIVE_TYPES = ("vbaproject", "macroenabled", "activex", "connections", "querytable")
_MAX_PARTS = 4096
_MAX_PART_BYTES = 16 * 1024 * 1024
_MAX_XML_BYTES = 64 * 1024 * 1024
_MAX_FIELD_DEPTH = 32
_MAX_FIELD_CHARS = 64 * 1024

# Word fields that only lay out or repeat text. Anything else (DDE, INCLUDETEXT,
# LINK, MACROBUTTON, a computed name and so on) is not.
_TEXT_FIELDS = frozenset({
    "ADVANCE", "AUTHOR", "AUTONUM", "AUTONUMLGL", "AUTONUMOUT", "BIBLIOGRAPHY",
    "CITATION", "COMMENTS", "CREATEDATE", "DATE", "DOCPROPERTY", "EDITTIME", "EQ",
    "FILENAME", "FILESIZE", "FORMCHECKBOX", "FORMDROPDOWN", "FORMTEXT", "HYPERLINK",
    "INDEX", "KEYWORDS", "LASTSAVEDBY", "LISTNUM", "MERGEFIELD", "NOTEREF", "NUMCHARS",
    "NUMPAGES", "NUMWORDS", "PAGE", "PAGEREF", "PRINTDATE", "REF", "REVNUM", "SAVEDATE",
    "SECTION", "SECTIONPAGES", "SEQ", "STYLEREF", "SUBJECT", "SYMBOL", "TA", "TC",
    "TIME", "TITLE", "TOA", "TOC", "USERNAME", "XE",
})
_ACTIVE_ELEMENTS = frozenset({"altChunk", "ddeLink", "oleLink"})
_ACTIVE_ACTIONS = (
    "ppaction://program", "ppaction://macro", "ppaction://ole", "ppaction://hlinkfile",
)
# Spreadsheet elements whose text is a formula, where "|" asks another program.
_FORMULA_ELEMENTS = frozenset({
    "f", "formula", "formula1", "formula2", "definedName",
    "calculatedColumnFormula", "totalsRowFormula",
})
_QUOTED_RE = re.compile(r'"[^"]*"')
# Functions that fetch from outside or call into the machine.
_OUTWARD_FORMULA_RE = re.compile(
    r"(?i)(?<![a-z0-9])(?:webservice|rtd|image|call|register(?:\.id)?|exec)\s*\("
)


def unread_errors(errors: list[str]) -> list[str]:
    """The errors that say part of the file was not read."""
    return [
        e for e in errors
        if not (e.startswith("ioc_extract: ") and " cut to " in e)
        and not e.startswith(_NOTHING_UNREAD)
    ]


def decode_text(data: bytes) -> str | None:
    """The whole file as text, or None if it is not plainly text."""
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    return None if _STRAY_CONTROL_RE.search(text) else text


class _Active(Exception):
    """A part holds something that can act, or cannot be checked."""


class _PartScan:
    """One XML part, read as a stream so that entities, CDATA and encodings are
    resolved before anything is compared."""

    def __init__(self, part: str) -> None:
        self.part = part
        self.content_types = part == "[content_types].xml"
        self.root = ""
        self.element = ""
        self.fields: list[list[str] | None] = []
        self.formula: list[str] = []
        self.size = 0

    def run(self, raw: bytes) -> None:
        parser = expat.ParserCreate(namespace_separator="}")
        parser.buffer_text = True
        parser.StartElementHandler = self.start
        parser.EndElementHandler = self.end
        parser.CharacterDataHandler = self.text
        parser.StartDoctypeDeclHandler = self.doctype
        parser.Parse(raw, True)
        for buffer in self.fields:
            if buffer is not None:
                self.field("".join(buffer))
        if self.root != _MAIN_PARTS.get(self.part, self.root):
            raise _Active("the main part is not what its name says")

    def doctype(self, *_args: object) -> None:
        raise _Active("a part declares a document type")

    def field(self, instruction: str) -> None:
        name = re.match(r"\s*([A-Za-z]+)", instruction)
        if not name or name[1].upper() not in _TEXT_FIELDS:
            raise _Active("a Word field that is not on the text-only list")

    def field_attributes(self, namespace: str, attributes: dict[str, str]) -> dict[str, str]:
        """The attributes of a field element. Another namespace can carry a
        second attribute of the same name, so only Word's own are accepted."""
        values = {}
        for key, value in attributes.items():
            space, _, local = key.rpartition("}")
            if local in _FIELD_ATTRIBUTES:
                if space != namespace:
                    raise _Active("a Word field written in a way that is not read")
                values[local] = value
        return values

    def start(self, name: str, attributes: dict[str, str]) -> None:
        namespace, _, self.element = name.rpartition("}")
        if not self.root:
            self.root = self.element
            if self.root not in _PART_ROOTS and not _CUSTOM_PART_RE.fullmatch(self.part):
                raise _Active("a part of a kind that is not analysed")
        if self.element in _ACTIVE_ELEMENTS:
            raise _Active(f"a {self.element} element")
        # Every value: two namespaces may give an element the same attribute.
        if any(mark in v.lower() for v in attributes.values() for mark in _ACTIVE_ACTIONS):
            raise _Active("an action that starts a program or macro")
        if self.element in _FIELD_ELEMENTS:
            if namespace not in _WORD_NAMESPACES:
                raise _Active("a Word field written in a way that is not read")
            values = self.field_attributes(namespace, attributes)
            if self.element == "fldSimple":
                self.field(values.get("instr", ""))
            elif self.element == "fldChar":
                self.field_mark(values.get("fldCharType", ""))
        elif self.content_types:
            self.content_type(attributes)

    def content_type(self, attributes: dict[str, str]) -> None:
        if any("}" in key for key in attributes):
            raise _Active("a content type written in a way that is not read")
        declared = attributes.get("ContentType", "").split(";")[0].strip().lower()
        if any(mark in declared for mark in _ACTIVE_TYPES):
            raise _Active("a part declared as something that can act")
        # A part read as XML under a picture's name would be passed over.
        part = (attributes.get("PartName") or "." + attributes.get("Extension", "")).lower()
        if (
            declared.endswith(("+xml", "/xml"))
            and not declared.startswith("image/")
            and not part.endswith(_XML_SUFFIXES)
        ):
            raise _Active("an XML part under another kind of name")

    def field_mark(self, kind: str) -> None:
        if kind == "begin":
            outer = self.fields[-1] if self.fields else None
            if outer is not None and not "".join(outer).strip():
                raise _Active("a Word field whose name is computed")
            if len(self.fields) >= _MAX_FIELD_DEPTH:
                raise _Active("Word fields nested too deep")
            self.fields.append([])
        elif self.fields and kind in ("separate", "end"):
            buffer = self.fields[-1]
            if buffer is not None:
                self.field("".join(buffer))
            if kind == "end":
                self.fields.pop()
            else:
                self.fields[-1] = None
        else:
            raise _Active("a Word field whose marks do not match")

    def end(self, name: str) -> None:
        if name.rpartition("}")[2] in _FORMULA_ELEMENTS and self.formula:
            bare = "".join(self.formula)
            # A pipe inside a quoted string is only text. A quoted sheet name or a
            # bracketed column name may hold a '"' of its own, which would pair with
            # another and hide what lies between, so then nothing is left out.
            if "'" not in bare and "[" not in bare:
                bare = _QUOTED_RE.sub("", bare)
            self.formula = []
            if "|" in bare:
                raise _Active("a formula that can start another program")
            if _OUTWARD_FORMULA_RE.search(bare):
                raise _Active("a formula that reaches outside the file")
        self.element = ""

    def text(self, data: str) -> None:
        if self.element in ("instrText", "delInstrText"):
            self.size += len(data)
            if self.size > _MAX_FIELD_CHARS:
                raise _Active("too much field text")
            buffer = self.fields[-1] if self.fields else None
            if buffer is not None:
                buffer.append(data)
            elif data.strip():
                raise _Active("field text outside a field")
        elif self.element in _FORMULA_ELEMENTS:
            self.formula.append(data)


def _ooxml_problem(data: bytes) -> str | None:
    """Why this Office package was not read in full, or None if it was."""
    end = data.rfind(b"PK\x05\x06")
    if not data.startswith(b"PK\x03\x04") or end < 0 or end + 22 != len(data):
        return "data before or after the Office package"
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            parts = package.infolist()
            names = [p.filename.lower() for p in parts]
            if len(parts) > _MAX_PARTS:
                return "too many parts"
            if len(set(names)) != len(names):
                return "two parts have the same name"
            if "[content_types].xml" not in names or not _MAIN_PARTS.keys() & set(names):
                return "not an Office package"
            for part, name in zip(parts, names, strict=True):
                if name.endswith(("/", *_PICTURE_SUFFIXES)):
                    continue
                if "printersettings" in name and name.endswith(".bin"):
                    continue
                if not name.endswith(_XML_SUFFIXES):
                    return "a part of a kind that is not analysed"
                if part.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    return "a part packed in a way that is not read"
                with package.open(part) as handle:
                    raw = handle.read(_MAX_PART_BYTES + 1)
                total += len(raw)
                if len(raw) > _MAX_PART_BYTES or total > _MAX_XML_BYTES:
                    return "parts too large to check"
                try:
                    _PartScan(name).run(raw)
                except expat.ExpatError:
                    # Office writes old drawing markup that is not well formed.
                    lowered = raw.lower()
                    marks = (b"instr", b"fldchar", b"altchunk", b"dde", b"ppaction", b"olelink")
                    if not name.endswith(".vml") or b"\0" in raw or any(
                        m in lowered for m in marks
                    ):
                        return "a part that is not well-formed XML"
    except _Active as e:
        return str(e)
    except Exception as e:  # noqa: BLE001 - unreadable, so not read
        return f"the package could not be read ({e.__class__.__name__})"
    return None


def assess(
    data: bytes,
    file_type: FileType,
    filename: str | None,
    pe: PeInfo | None,
    ole: OleInfo | None,
    pdf: PdfInfo | None,
    errors: list[str],
) -> Coverage:
    """What was checked, what was not, and whether that is the whole file."""
    checked = ["text strings and indicators"]
    if not any(e.startswith("yara") for e in errors):
        checked.append("starter YARA rules")
    not_checked: list[str] = []
    problems = [f"not read: {e}" for e in unread_errors(errors)]
    detected = file_type.detected

    if detected == "pe":
        if pe and pe.signature_verified and pe.signature_trust_tier in (
            "reputably_signed", "trusted_publisher"
        ):
            checked.append("signature, chain to a trusted root, sections and imports")
            not_checked.append("what the program does when it runs")
        else:
            problems.append("a program with no verified signature from a trusted root")
    elif detected == "pdf":
        tail = data[data.rfind(b"%%EOF") + 5 :] if b"%%EOF" in data else b"missing"
        if pdf is None or not pdf.walked:
            problems.append("the PDF objects were not all read")
        elif pdf.has_embedded_files or pdf.has_xfa:
            problems.append("embedded files or XFA forms are not analysed")
        elif pdf.unconfirmed_keywords:
            problems.append("action names outside the objects that were read")
        elif pdf.not_inert:
            problems.append("; ".join(pdf.not_inert))
        elif not data.startswith(b"%PDF-") or tail.strip(b" \t\r\n\f\0"):
            problems.append("data before the PDF header or after its end")
        else:
            checked.append("the names in every PDF object")
            not_checked.append("page text, fonts and images")
    elif detected == "ooxml":
        if ole is None:
            problems.append("Office analysis did not run")
        elif ole.has_macros or ole.has_xlm:
            problems.append("macros are not analysed far enough to clear a file")
        elif ole.external_loading:
            problems.append("content loaded from outside the file")
        elif problem := _ooxml_problem(data):
            problems.append(problem)
        else:
            checked.append("every part, for macros, fields, links and embedded files")
            not_checked.append("pictures and the meaning of the text")
    elif detected == "text" and (filename or "").lower().endswith(_TEXT_SUFFIXES):
        text = decode_text(data)
        if text is None:
            problems.append("bytes that are not plain text")
        elif text.lstrip().startswith(("{\\rt", "<")):
            problems.append("markup or rich text, which is not analysed")
        elif len(text) > TEXT_BUDGET:
            problems.append("a text too long to be sent whole to the model")
        else:
            checked.append("the whole text")
    else:
        problems.append("this kind of file is not analysed in full")

    return Coverage(
        complete=not problems, checked=checked, not_checked=problems + not_checked
    )
