"""PE32 / PE32+ (Windows executable) static analyser.

Wraps ``pefile`` to extract the static-analysis facts that matter for malware
triage:

- Machine architecture (i386 / amd64 / arm64)
- DLL vs EXE vs driver (subsystem-derived)
- Compilation timestamp (lying timestamps are themselves a signal)
- Entry point + image base
- Section list with per-section entropy (>7.0 = packed/encrypted)
- Imported DLLs and the subset of imports that are commonly abused by malware
- Exports (DLLs only)
- Authenticode signature status

Why pefile specifically:
- Pure Python, no C extension — installs cleanly on Alpine + Windows + macOS
  from a wheel, no compiler dance.
- Active maintenance (Ero Carrera, 15+ years).
- Returns a structured object tree we can walk safely, vs. ``lief`` which is
  more powerful but ships a C++ extension that drags ~10 MB into the image.

Robustness contract: **never raises**. ``pefile.PE()`` is famous for choking
on hand-crafted PE samples with intentional structural quirks (e.g. CFF
Explorer fuzz tests), and a 500 on a single weird sample would take down the
whole analyze endpoint. All exceptions get absorbed into the ``errors`` return
value with a redacted reason — never including the parse trace which would
leak pefile version details.

Resource bounds:
- _MAX_PE_BYTES: skip the parse if the file is larger than 32 MB. The route
  caps at 25 MB so this is defence-in-depth. pefile's section parsing is
  O(n_sections), unbounded if the section count is corrupt — capping the
  file size bounds the worst-case malloc.
- _MAX_DLLS / _MAX_SECTIONS: cap returned list sizes for the same reason
  the strings extractor does — bounds the JSON response and the LLM prompt.
  Every import pefile reads is checked against the suspicious list. It counts
  both thunk tables against 8192, so past about 4,000 imports the file is
  reported as not read in full.

Reference list of suspicious imports curated from:
- MITRE ATT&CK T1055 (Process Injection)
- T1059 (Command and Scripting Interpreter)
- T1027 (Obfuscated Files or Information)
- T1106 (Native API)
"""

from __future__ import annotations

import contextlib
import logging
import math
from collections import Counter
from datetime import UTC, datetime
from typing import Any

from verdict_api.analyzers import authenticode
from verdict_api.enrichment import trusted_publishers
from verdict_api.schemas.analysis import PeInfo

logger = logging.getLogger("verdict.analyzers.pe")

# Skip the pefile parse for very large blobs — defence-in-depth on top of the
# route-level 25 MB upload cap.
_MAX_PE_BYTES = 32 * 1024 * 1024

# Truncation caps on the structured output (bound the response size and
# the future LLM prompt budget).
_MAX_SECTIONS = 64
_MAX_DLLS = 64
_MAX_EXPORTS = 256
_ENTROPY_PIECE = 1024 * 1024
_IMPORT_DESCRIPTOR = 20
_DELAY_DESCRIPTOR = 32

# Common malware-abused Win32 APIs. Curated, not exhaustive — additions welcome
# but each one bloats every PE's response so be selective. Lowercase for
# case-insensitive matching (Win32 API names are case-insensitive at link time).
_SUSPICIOUS_IMPORTS = frozenset(
    {
        # Process injection (T1055)
        "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex",
        "writeprocessmemory", "readprocessmemory",
        "createremotethread", "createremotethreadex",
        "ntcreatethreadex", "rtlcreateuserthread",
        "queueuserapc", "setthreadcontext", "getthreadcontext",
        "ntmapviewofsection", "ntunmapviewofsection",
        # Process control (T1055.012 — process hollowing)
        "createprocess", "createprocessa", "createprocessw",
        "createprocessasusera", "createprocessasuserw",
        "openprocess", "ntopenprocess",
        "resumethread", "suspendthread",
        # DLL injection (T1574.001 + T1055.001)
        "loadlibrary", "loadlibrarya", "loadlibraryw",
        "loadlibraryex", "loadlibraryexa", "loadlibraryexw",
        "getprocaddress", "getmodulehandlea", "getmodulehandlew",
        # Privilege escalation / token theft (T1134)
        "adjusttokenprivileges", "lookupprivilegevaluea", "lookupprivilegevaluew",
        "openprocesstoken", "duplicatetokenex",
        # Persistence + scripting (T1059)
        "regcreatekey", "regcreatekeyex", "regcreatekeyexa", "regcreatekeyexw",
        "regsetvalueex", "regsetvalueexa", "regsetvalueexw",
        "winexec", "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
        # Network — C2 / exfil
        "internetopena", "internetopenw", "internetopenurla", "internetopenurlw",
        "httpsendrequesta", "httpsendrequestw", "httpopenrequesta", "httpopenrequestw",
        "winhttpconnect", "winhttpopen", "winhttpopenrequest", "winhttpsendrequest",
        "wsastartup", "wsasocket", "wsaconnect",
        "send", "recv", "connect",
        # AV / sandbox evasion (T1622, T1497)
        "isdebuggerpresent", "checkremotedebuggerpresent",
        "ntqueryinformationprocess", "ntqueryinformationthread",
        "outputdebugstringa", "outputdebugstringw",
        "getticktick", "gettickcount64", "queryperformancecounter",
        # Crypto / packing
        "cryptdecrypt", "cryptencrypt", "cryptcreatehash", "crypthashdata",
        "bcryptdecrypt", "bcryptencrypt",
        # Anti-analysis / VM detection — many are by import name not API
        "getsysteminfo", "globalmemorystatusex", "getlogicaldrives",
    }
)

# Kernel-mode (ntoskrnl.exe / hal.dll) APIs abused by malicious drivers and
# rootkits. CRITICAL GAP closer (2026-06-18): _SUSPICIOUS_IMPORTS above is
# entirely userland, so a malicious .sys importing only Zw*/Ps*/Ob*/Mm* kernel
# routines showed suspicious_imports=[] and triaged 'clean'. A driver runs in
# ring-0; these are the routines a BYOVD payload, kernel hook, or process-kill
# driver reaches for. Same lowercase-membership matching as the userland set;
# kept separate only for provenance. Curated from MITRE T1014 (Rootkit),
# T1068 (Exploitation for Priv-Esc / BYOVD), T1562.001 (Impair Defenses).
_SUSPICIOUS_KERNEL_IMPORTS = frozenset(
    {
        # Cross-process memory + handle access from ring-0 (EDR/AV kill, injection)
        "zwopenprocess", "ntopenprocess", "zwterminateprocess", "ntterminateprocess",
        "zwreadvirtualmemory", "zwwritevirtualmemory",
        "obreferenceobjectbyhandle", "obopenobjectbypointer",
        "pslookupprocessbyprocessid", "pslookupthreadbythreadid",
        "kestackattachprocess", "keunstackdetachprocess",
        # Notify-routine / callback registration (rootkit hooking, EDR blinding)
        "obregistercallbacks", "obunregistercallbacks",
        "pssetcreateprocessnotifyroutine", "pssetcreateprocessnotifyroutineex",
        "pssetcreatethreadnotifyroutine", "pssetloadimagenotifyroutine",
        "cmregistercallback", "cmregistercallbackex",
        # Raw physical / IO memory mapping (BYOVD primitive, DMA, patching)
        "mmmapiospace", "mmmapiospaceex", "mmgetphysicaladdress",
        "mmmaplockedpagesspecifycache", "mmgetsystemroutineaddress",
        "zwmapviewofsection", "ntmapviewofsection",
        # Driver / device plumbing + symbolic links (common to all drivers, but
        # paired with the above is signal)
        "iocreatedevice", "iocreatesymboliclink", "iodeletesymboliclink",
        # SSDT / system-information probing
        "keservicedescriptortable", "zwquerysysteminformation",
        "ntquerysysteminformation",
        # File / registry ops from kernel (payload drop, persistence)
        "zwcreatefile", "zwopenkey", "zwsetvaluekey",
    }
)

# Single membership set the import scanner checks against — userland ∪ kernel.
# Built once at import time so the per-import hot loop is a single frozenset
# lookup regardless of subsystem.
_ALL_SUSPICIOUS_IMPORTS = _SUSPICIOUS_IMPORTS | _SUSPICIOUS_KERNEL_IMPORTS

# Machine type IDs (PE/COFF spec §3.3.1)
_MACHINE_TYPES = {
    0x014C: "i386",
    0x0200: "ia64",
    0x8664: "amd64",
    0x01C0: "arm",
    0xAA64: "arm64",
    0x01C4: "armv7",
}

# Subsystem IDs (PE/COFF spec §3.4.2) — relevant subset.
_SUBSYSTEM_DRIVER = 1  # IMAGE_SUBSYSTEM_NATIVE — bootloaders + drivers


def analyze(data: bytes) -> tuple[PeInfo | None, list[str]]:
    """Parse a PE file with ``pefile`` and return the structured facts.

    Args:
        data: full file contents.

    Returns:
        ``(PeInfo or None, errors)``. ``None`` if parsing fails completely;
        otherwise a partially-populated PeInfo with whatever pefile managed
        to extract. ``errors`` carries one string per absorbed exception
        (extractor-name : exception-class-name, no parse trace).
    """
    if not data:
        return None, ["pe: empty input"]
    if len(data) > _MAX_PE_BYTES:
        return None, [f"pe: skipped, size {len(data)} > {_MAX_PE_BYTES}"]

    # Lazy import — pefile's import time isn't free; this keeps the module
    # importable for tests that don't exercise PE.
    try:
        import pefile  # type: ignore[import-untyped]
    except ImportError as e:
        return None, [f"pe: pefile import failed: {e.__class__.__name__}"]

    errors: list[str] = []
    info = PeInfo()

    try:
        # ``fast_load=True`` skips resource/relocation parse on construction
        # (~5x speedup on large samples). We pull the data dirs we need below.
        pe = pefile.PE(data=data, fast_load=True)
    except Exception as e:  # noqa: BLE001
        # Generic failure to even open. Don't echo the pefile message — it
        # can include offsets that an adversarial sample is probing for.
        return None, [f"pe: parse failed ({e.__class__.__name__})"]

    try:
        # ---- File header facts ----
        try:
            fh = pe.FILE_HEADER
            info.machine = _MACHINE_TYPES.get(fh.Machine, f"unknown(0x{fh.Machine:04x})")
            characteristics = fh.Characteristics
            info.is_dll = bool(characteristics & 0x2000)  # IMAGE_FILE_DLL
            info.is_exe = not info.is_dll
            try:
                info.timestamp = datetime.fromtimestamp(fh.TimeDateStamp, tz=UTC)
            except (OSError, OverflowError, ValueError):
                # TimeDateStamp can be 0 or wildly out of range on malware
                # samples — explicit None rather than crashing.
                info.timestamp = None
        except Exception as e:  # noqa: BLE001
            errors.append(f"pe.file_header: {e.__class__.__name__}")

        # ---- Optional header facts ----
        try:
            oh = pe.OPTIONAL_HEADER
            info.entry_point = f"0x{oh.AddressOfEntryPoint:08x}"
            info.image_base = f"0x{oh.ImageBase:x}"
            if oh.Subsystem == _SUBSYSTEM_DRIVER:
                info.is_driver = True
                info.is_exe = False
        except Exception as e:  # noqa: BLE001
            errors.append(f"pe.optional_header: {e.__class__.__name__}")

        # ---- Sections + entropy ----
        try:
            # Headers may point many sections at the same bytes. Measure each
            # range once, and stop after twice the file's size in total.
            measured: dict[tuple[int, int], float] = {}
            budget = 2 * len(data)
            skipped = 0
            outside = False
            # pefile drops what it cannot read, so compare with the header.
            declared = pe.FILE_HEADER.NumberOfSections
            if not declared or len(pe.sections) != declared:
                errors.append("pe.sections: the section table was not read in full")
            for sec in (pe.sections or [])[:_MAX_SECTIONS]:
                name = _decode_section_name(sec.Name)
                key = (int(sec.PointerToRawData), int(sec.SizeOfRawData))
                ent = measured.get(key)
                if ent is None and key[1] <= budget:
                    raw_data = sec.get_data()
                    budget -= len(raw_data)
                    ent = measured[key] = _entropy(raw_data) if raw_data else 0.0
                    outside = outside or (bool(key[1]) and not raw_data)
                elif ent is None:
                    skipped += 1
                info.sections.append(
                    {
                        "name": name,
                        "virtual_size": int(sec.Misc_VirtualSize),
                        "raw_size": int(sec.SizeOfRawData),
                        "entropy": None if ent is None else round(ent, 3),
                    }
                )
            if outside:
                errors.append("pe.sections: a section lies outside the file")
            if skipped:
                errors.append(
                    f"pe.sections: entropy skipped for {skipped} overlapping sections"
                )
        except Exception as e:  # noqa: BLE001
            errors.append(f"pe.sections: {e.__class__.__name__}")

        # ---- Imports + suspicious-import flagging ----
        # Delay-loaded imports are called like any other, so both tables count.
        flagged: set[str] = set()
        complete = True
        for directory, attribute, size in (
            ("IMAGE_DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_IMPORT", _IMPORT_DESCRIPTOR),
            (
                "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
                "DIRECTORY_ENTRY_DELAY_IMPORT",
                _DELAY_DESCRIPTOR,
            ),
        ):
            try:
                # fast_load=True skipped this — pull it now.
                seen_warnings = len(pe.get_warnings())
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[directory]])
                entries = getattr(pe, attribute, None) or []
                _scan_imports(entries, info, flagged)
                # pefile stops early or drops a DLL without raising.
                if any(
                    "import" in w.lower() and not w.startswith("Imported symbols contain")
                    for w in pe.get_warnings()[seen_warnings:]
                ) or not _all_descriptors_read(pe, directory, size, len(entries)):
                    complete = False
            except Exception as e:  # noqa: BLE001
                errors.append(f"pe.imports: {e.__class__.__name__}")
        if not complete:
            errors.append("pe.imports: the import tables were not read in full")

        # ---- Exports (DLLs only) ----
        if info.is_dll:
            try:
                pe.parse_data_directories(
                    directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
                )
                exp_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
                if exp_dir:
                    for sym in (exp_dir.symbols or [])[:_MAX_EXPORTS]:
                        name = _decode_name(sym.name) if sym.name else None
                        if name:
                            info.exports.append(name)
            except Exception as e:  # noqa: BLE001
                errors.append(f"pe.exports: {e.__class__.__name__}")

        # ---- Authenticode signature (presence + CLAIMED signer) ----
        try:
            # ``authenticode.inspect`` reads the embedded WIN_CERTIFICATE blob:
            #   * present → an embedded Authenticode signature exists, and
            #   * signer_common_name → the leaf cert's CLAIMED subject CN.
            # CRITICAL: neither is verified. The signature math is NOT checked
            # and the chain is NOT validated. So `signer` is an unverified CLAIM
            # — anyone can embed Microsoft's public cert. It is display/context
            # only and NEVER grants trust. Also note many legit System32 binaries
            # are catalog-signed with NO embedded blob, so present=False ≠ untrusted.
            sig = authenticode.inspect(pe, data)
            info.signed = sig.present
            info.signer = sig.signer_common_name
        except Exception as e:  # noqa: BLE001
            errors.append(f"pe.signed: {e.__class__.__name__}")

        # ---- Authenticode CRYPTOGRAPHIC verification + trusted publisher ----
        try:
            # Distinct from the presence/claimed-name read above. ``verify``
            # actually validates the embedded PKCS#7 signature against THIS
            # file's bytes (signer-info signature + messageDigest binding +
            # recomputed Authenticode PE hash). ``verified=True`` proves
            # integrity + authenticity-to-the-leaf-cert — NOT chain trust. It
            # fails closed: any parse error / digest mismatch / unsupported alg
            # leaves verified=False with an honest status.
            ver = authenticode.verify(pe, data)
            info.signature_verified = ver.verified
            info.signature_status = ver.status
            if ver.chain_status == "roots-unavailable":
                # Say why, or "none" reads as "signed by an unknown root".
                errors.append(
                    "pe.verify: trusted root list not installed, signer chain not checked"
                )
            # publisher_trusted / publisher_name come ONLY from a VERIFIED leaf
            # thumbprint that is on the curated allowlist — never from the
            # forgeable ``signer`` claim. Gate strictly on ver.verified first so
            # an unverified (or merely-present) signature can never set them.
            if ver.verified and ver.thumbprint_sha256:
                trusted, publisher = trusted_publishers.is_trusted_publisher(
                    ver.thumbprint_sha256
                )
                info.publisher_trusted = trusted
                info.publisher_name = publisher
            # GENERAL trust tier (P1 follow-up). Precedence: a curated-allowlist
            # publisher is the strongest (Tier-2); else a verified signature
            # that chains to a vendored public root is "reputably signed"
            # (Tier-1). Anything else — including a verified
            # signature whose chain does NOT reach a trusted root (self-signed /
            # attacker-rooted) — is "none" and grants no trust.
            if info.publisher_trusted:
                info.signature_trust_tier = "trusted_publisher"
            elif ver.verified and ver.chain_trusted:
                info.signature_trust_tier = "reputably_signed"
            else:
                info.signature_trust_tier = "none"
        except Exception as e:  # noqa: BLE001
            # Fail-closed: leave signature_verified=False; record the honest
            # reason rather than crashing the analyzer.
            info.signature_verified = False
            info.signature_status = "parse-error"
            info.signature_trust_tier = "none"
            errors.append(f"pe.verify: {e.__class__.__name__}")
    finally:
        # pefile holds the full file in a ``__data__`` member — explicit close
        # so a 25 MB upload doesn't sit pinned until the next GC.
        with contextlib.suppress(Exception):
            pe.close()

    return info, errors


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _scan_imports(entries: list[Any], info: PeInfo, flagged: set[str]) -> None:
    """Add the DLL names, and each suspicious function name not yet ``flagged``.

    Every import is checked: a cap here would let a long list hide what follows
    it. Each flagged name is listed once, so the output is bounded by the size of
    the list it is checked against.
    """
    for entry in entries:
        dll_name = _decode_name(entry.dll)
        if dll_name and dll_name not in info.imports and len(info.imports) < _MAX_DLLS:
            info.imports.append(dll_name)
        for imp in entry.imports or []:
            name = _decode_name(imp.name) if imp.name else None
            if not name:
                continue
            lowered = name.lower()
            if lowered in _ALL_SUSPICIOUS_IMPORTS and lowered not in flagged:
                flagged.add(lowered)
                # Format as "kernel32.dll!VirtualAlloc" so the LLM prompt has
                # the DLL context — same API name in two DLLs has very
                # different threat implications. Kernel routines surface as
                # "ntoskrnl.exe!ZwOpenProcess".
                info.suspicious_imports.append(f"{dll_name}!{name}")


def _all_descriptors_read(pe: Any, directory: str, size: int, read: int) -> bool:
    """Whether every descriptor of a declared import table was read. A file that
    declares no table is complete; a declared table that yields nothing is not.
    """
    import pefile  # type: ignore[import-untyped]

    index = pefile.DIRECTORY_ENTRY[directory]
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    rva = directories[index].VirtualAddress if index < len(directories) else 0
    if not rva:
        return True
    # One past what was read must be the null descriptor.
    for number in range(read + 1):
        if not pe.get_data(rva + number * size, size).strip(b"\0"):
            return number == read and read > 0
    return False


def _decode_section_name(raw: Any) -> str:
    """Section names are 8 ASCII bytes (PE/COFF §3.1), NUL-padded. pefile
    returns them as bytes. Common values: .text, .data, .rdata, .reloc, .rsrc.
    Packers often use suggestive names like UPX0/UPX1 or hand-rolled ones."""
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        try:
            return raw.rstrip(b"\x00").decode("ascii", errors="replace")
        except Exception:  # noqa: BLE001
            return raw.hex()
    return str(raw)


def _decode_name(raw: Any) -> str | None:
    """DLL / function names from pefile come back as bytes. Some malware uses
    non-ASCII bytes for evasion — decode with replacement, never raise."""
    if raw is None:
        return None
    if isinstance(raw, bytes):
        try:
            return raw.decode("ascii", errors="replace").strip()
        except Exception:  # noqa: BLE001
            return None
    return str(raw)


def _entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte. 0 = constant, ~8 = uniform random.
    > 7.0 is the conventional packed-or-encrypted threshold; > 7.5 is strong.

    """
    if not data:
        return 0.0
    n = len(data)
    ent = 0.0
    # Counter counts in C, several times faster than a Python loop. One call
    # holds the interpreter lock, stalling every thread, so count in pieces.
    counts: Counter[int] = Counter()
    for start in range(0, n, _ENTROPY_PIECE):
        counts.update(data[start : start + _ENTROPY_PIECE])
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent
