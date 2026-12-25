"""Allowlist of well-known operating-system artifacts that the loose IOC
regexes mis-extract as network indicators.

Why this exists
---------------
The domain regex matches ``libc.so`` because ``.so`` is the Somalia ccTLD; it
would match ``parser.pm`` (``.pm`` = Saint-Pierre), ``lib.rs`` (``.rs`` =
Serbia), ``main.ml`` (``.ml`` = Mali). A whole class of OS / language artifacts
collide with *real* ccTLDs, so IANA-TLD validation cannot separate them — the
rightmost label genuinely is a registered TLD. The discriminator is that these
are **named, well-known OS artifacts**, not network infrastructure.

Crucially we do NOT solve this by adding ``so``/``pl``/``rs``/``ml`` to the
file-extension denylist: ``.pl`` (Poland), ``.so`` (Somalia), ``.rs`` (Serbia)
are popular real ccTLDs, so a blanket extension drop would silently delete
legitimate-domain IOCs (a false negative is worse than the false positive we're
fixing). Instead we discriminate on two narrow, conservative signals:

1. **Shape** — :func:`is_shared_library` matches unambiguous shared-library
   shapes: a ``lib``-prefixed ELF object (``libc.so``), any versioned ELF
   object (``foo.so.6`` → base ``foo.so``), a macOS ``*.dylib``, or a kernel
   module ``*.ko``. These are libraries *regardless* of a TLD collision.
2. **Allowlist** — :data:`OS_ARTIFACT_DESCRIPTIONS` maps exact, well-known
   artifact names (system loaders, core libraries, system DLLs, core OS
   processes) to a human-readable descriptor. The descriptor doubles as the
   per-IOC "what it is / what it's used for" surface elsewhere in the pipeline.

Both signals only ever REMOVE a candidate from the network-IOC soup or LABEL a
known-benign artifact. An attacker who literally names C2 infrastructure
``libc.so`` can still be caught by the LLM narrative. We accept
that long-tail to kill the common, real false positive (a Linux ELF that names
``libc.so.6`` in its strings is not contacting a Somali domain).
"""

from __future__ import annotations

import re

# --------------------------------------------------------------------------- #
# Shape detection                                                             #
# --------------------------------------------------------------------------- #

# Versioned ELF shared object, e.g. ``libc.so.6``, ``ld-linux-x86-64.so.2``,
# ``libssl.so.1.1``. The domain regex truncates these at the first non-letter
# label (``libc.so.6`` → candidate ``libc.so``), so we recover the base form
# ``<name>.so`` from the *blob* and treat any base seen with a numeric version
# suffix as a definite library. ``[\w+-]`` deliberately excludes ``.`` so the
# captured base starts at the library name, not an earlier dotted token.
_RE_VERSIONED_SO = re.compile(r"\b([\w+-]{1,64}\.so)\.\d", re.IGNORECASE)
# For a whole file: find the suffix first, then the name in front of it. Trying
# _RE_VERSIONED_SO at every position costs 64 steps each.
_RE_SO_SUFFIX = re.compile(r"\.so\.\d", re.IGNORECASE)
_RE_SO_NAME = re.compile(r"\b[\w+-]{1,64}\.so\Z", re.IGNORECASE)


def is_shared_library(name: str) -> bool:
    """True if ``name`` is an unambiguous shared-library / kernel-module shape.

    Matches (case-insensitive):
      * ``lib``-prefixed ELF shared object — ``libc.so``, ``libssl.so``
      * macOS dynamic library — ``libsystem.dylib``, ``foo.dylib``
      * Linux kernel module — ``nf_tables.ko``

    Deliberately does NOT match a bare ``foo.so`` (no ``lib`` prefix, no
    version) — that is genuinely ambiguous with a Somali domain and is left to
    the versioned-base scan or the allowlist. Lowercase-insensitive.
    """
    n = name.lower()
    if n.endswith(".dylib") or n.endswith(".ko"):
        return True
    return n.endswith(".so") and n.startswith("lib")


def shared_library_bases(blob: str) -> set[str]:
    """Recover ``<name>.so`` bases that appear *versioned* in ``blob``.

    ``ctypes.CDLL('libc.so.6')`` → ``{"libc.so"}``. A ``.so`` token carrying a
    numeric version suffix is, unambiguously, a shared library — even when the
    name lacks a ``lib`` prefix (``ld-linux-x86-64.so.2``). Returned lowercase
    for direct set-membership against lowercased domain candidates.
    """
    found: set[str] = set()
    used = 0  # as finditer would, do not start inside the previous match
    for suffix in _RE_SO_SUFFIX.finditer(blob):
        end = suffix.start() + 3
        name = _RE_SO_NAME.search(blob, max(used, end - 67), end)
        if name:
            found.add(name.group(0).lower())
            used = suffix.end()
    return found


# --------------------------------------------------------------------------- #
# Exact-name allowlist + human descriptors                                    #
# --------------------------------------------------------------------------- #
# Maps a well-known OS artifact (lowercased) to a one-line descriptor. Used to
#   (a) exclude domain-shaped artifacts the shape rules don't cover (the
#       non-``lib`` loaders), and
#   (b) feed the per-IOC "what it is" descriptor surface.
# Keep entries factual and short. ``lib*.so`` entries are mostly here for their
# descriptor — the shape rule already excludes them from domains.

OS_ARTIFACT_DESCRIPTIONS: dict[str, str] = {
    # --- Linux core shared libraries -------------------------------------- #
    "libc.so": "GNU/Linux C standard library — core syscalls, memory, and string routines",
    "libm.so": "C math library (libm)",
    "libdl.so": "Dynamic-linking interface (dlopen/dlsym)",
    "libpthread.so": "POSIX threads (pthreads) library",
    "librt.so": "POSIX realtime extensions library",
    "libstdc++.so": "GNU C++ standard library",
    "libgcc_s.so": "GCC low-level runtime support library",
    "libssl.so": "OpenSSL TLS/SSL library",
    "libcrypto.so": "OpenSSL cryptographic primitives library",
    "libz.so": "zlib compression library",
    "libselinux.so": "SELinux userspace library",
    "libresolv.so": "DNS resolver library",
    "libnsl.so": "Network Services Library (NIS/RPC)",
    "libcap.so": "POSIX capabilities library",
    "libudev.so": "udev device-management library",
    "libsystemd.so": "systemd integration library",
    "libcrypt.so": "password-hashing (crypt) library",
    "libutil.so": "system utility functions library",
    # --- Linux dynamic loaders (non-lib prefix; usually versioned) -------- #
    "ld-linux.so": "Linux dynamic loader/linker (32-bit)",
    "ld-linux-x86-64.so": "Linux dynamic loader/linker (x86-64)",
    "ld-linux-aarch64.so": "Linux dynamic loader/linker (ARM64)",
    "ld-musl-x86_64.so": "musl libc dynamic loader (x86-64)",
    # --- macOS dynamic libraries ------------------------------------------ #
    "libsystem.dylib": "macOS core system library",
    "libobjc.dylib": "macOS Objective-C runtime",
    # --- Windows system DLLs (descriptor surface; .dll already filtered) -- #
    "kernel32.dll": "Windows core kernel API (process/memory/file/threads)",
    "ntdll.dll": "Windows native API and syscall stubs",
    "user32.dll": "Windows user-interface / windowing API",
    "advapi32.dll": "Windows advanced services (registry, security, services)",
    "ws2_32.dll": "Windows Sockets 2 networking API",
    "wininet.dll": "Windows Internet (WinINet) HTTP/FTP client API",
    "shell32.dll": "Windows Shell API",
    "gdi32.dll": "Windows graphics device interface",
    "ole32.dll": "Windows COM/OLE library",
    "crypt32.dll": "Windows cryptography and certificate API",
    "msvcrt.dll": "Microsoft C runtime library",
    # --- Core OS processes (descriptor surface; no domain collision) ------ #
    "systemd": "Linux system and service manager (PID 1)",
    "init": "Unix init process (PID 1)",
    "bash": "GNU Bourne-Again shell",
    "sh": "POSIX shell",
    "sshd": "OpenSSH server daemon",
    "cron": "Unix job scheduler daemon",
    "svchost.exe": "Windows generic service host process",
    "explorer.exe": "Windows shell / file-manager process",
    "lsass.exe": "Windows Local Security Authority subsystem",
    "services.exe": "Windows service control manager process",
    "csrss.exe": "Windows client/server runtime subsystem",
    "winlogon.exe": "Windows logon process",
}

# Domain-shaped artifacts the shape rules don't already cover. The shape rule
# excludes ``lib*.so`` and ``*.dylib``/``*.ko``; the versioned-base scan
# excludes anything seen as ``*.so.<n>``. This set catches the residual exact
# names that can appear UN-versioned and WITHOUT a lib prefix — chiefly the
# loaders. Lowercased.
DOMAIN_SHAPED_OS_ARTIFACTS: frozenset[str] = frozenset(
    name
    for name in OS_ARTIFACT_DESCRIPTIONS
    if name.endswith(".so") and not name.startswith("lib")
)


def os_artifact_description(name: str) -> str | None:
    """Human descriptor for a known OS artifact, or ``None`` if unknown.

    Resolves exact names directly, and versioned ELF objects via their base
    (``libc.so.6`` → ``libc.so``). Used by the per-IOC descriptor surface.
    """
    if not name:
        return None
    n = name.lower()
    if n in OS_ARTIFACT_DESCRIPTIONS:
        return OS_ARTIFACT_DESCRIPTIONS[n]
    # Strip a numeric .so version suffix and retry the base.
    m = _RE_VERSIONED_SO.match(n + " ") if ".so." in n else None
    if m and m.group(1) in OS_ARTIFACT_DESCRIPTIONS:
        return OS_ARTIFACT_DESCRIPTIONS[m.group(1)]
    return None


__all__ = [
    "is_shared_library",
    "shared_library_bases",
    "os_artifact_description",
    "OS_ARTIFACT_DESCRIPTIONS",
    "DOMAIN_SHAPED_OS_ARTIFACTS",
]
