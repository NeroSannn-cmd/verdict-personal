"""Run one parsing job in a process of its own, with a deadline and a memory cap.

Each parser has its own limits, but a shape nobody has tried can still loop or
use gigabytes, and a thread cannot be killed. A spawned process can: when it
runs out of time or memory, or dies, the API carries on and says the analysis
did not finish. The child is not a sandbox: it has the user's rights.

On Windows a job object caps the memory and ends the child if the API ends. On
POSIX the cap is ``RLIMIT_AS``, which some systems (macOS) do not enforce.
"""

from __future__ import annotations

import contextlib
import multiprocessing
import os
import threading
from collections.abc import Callable
from multiprocessing.connection import Connection
from typing import Any

# False runs the job in the calling thread. Tests that patch a parser need that.
ENABLED = True
DEADLINE_SECONDS = 60.0
MEMORY_LIMIT_BYTES = 1536 * 1024 * 1024


class DidNotFinish(Exception):
    """The job gave no result. The message says why, in fixed words."""


def run(job: Callable[..., Any], data: bytes, *args: Any) -> Any:
    """``job(data, *args)`` in a new process. ``job`` must be a module-level
    function. Blocks; call from a worker thread."""
    if not ENABLED:
        return job(data, *args)
    context = multiprocessing.get_context("spawn")
    ours, theirs = context.Pipe()
    process = context.Process(
        target=_child, args=(theirs, job, MEMORY_LIMIT_BYTES), daemon=True
    )
    timed_out = threading.Event()

    def stop() -> None:
        timed_out.set()
        process.kill()

    timer = threading.Timer(DEADLINE_SECONDS, stop)
    handle = None
    try:
        process.start()
        theirs.close()
        # The child waits for the data, so the cap is on before any parsing.
        handle = _cap_memory(process)
        timer.start()
        ours.send_bytes(data)
        ours.send(args)
        ok, value = ours.recv()
    except (EOFError, OSError) as e:
        reason = "it took too long" if timed_out.is_set() else "the parser process stopped"
        raise DidNotFinish(reason) from e
    finally:
        timer.cancel()
        with contextlib.suppress(Exception):
            process.kill()
            process.join(10)
        ours.close()
        if handle is not None:
            _close_handle(handle)
    if not ok:
        raise DidNotFinish(f"the parser failed ({value})")
    return value


def _child(pipe: Connection, job: Callable[..., Any], memory_limit: int) -> None:
    if os.name != "nt":
        with contextlib.suppress(Exception):
            import resource

            resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
    data = pipe.recv_bytes()
    args = pipe.recv()
    try:
        pipe.send((True, job(data, *args)))
    except BaseException as e:  # noqa: BLE001 - the parent reports it
        pipe.send((False, e.__class__.__name__))


def _cap_memory(process: Any) -> int | None:
    """Put a Windows child in a job object with a memory cap. Raises OSError if
    the cap cannot be set, so that nothing is parsed without it."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class Extended(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", Basic),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = wintypes.HANDLE
    kernel.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]
    kernel.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    job = kernel.CreateJobObjectW(None, None)
    limits = Extended()
    # PROCESS_MEMORY | KILL_ON_JOB_CLOSE
    limits.BasicLimitInformation.LimitFlags = 0x0100 | 0x2000
    limits.ProcessMemoryLimit = MEMORY_LIMIT_BYTES
    if not (
        job
        and kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
        and kernel.AssignProcessToJobObject(job, int(process._popen._handle))
    ):
        error = ctypes.get_last_error()
        if job:
            _close_handle(job)
        raise OSError(error, "the memory cap could not be set")
    return job


def _close_handle(handle: int) -> None:
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle(handle)
