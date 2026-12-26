# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Run Verdict on this machine: install, build, start the API and the web app.

    uv run scripts/run.py [--api-port 8080] [--web-port 3000]

Installs from the lockfiles only. Both servers listen on 127.0.0.1. Ctrl+C stops
them. No command goes through a shell, and the only values taken from the command
line are the two port numbers.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
API_DIR = ROOT / "apps" / "api"
WEB_DIR = ROOT / "apps" / "web"
NEXT_BIN = WEB_DIR / "node_modules" / "next" / "dist" / "bin" / "next"

HOST = "127.0.0.1"
DEFAULT_API_PORT = 8080
DEFAULT_WEB_PORT = 3000
MIN_NODE = (20, 9)
START_TIMEOUT_SECONDS = 90

_HOW_TO_INSTALL = {
    "uv": "Install it from https://docs.astral.sh/uv/ and open a new terminal.",
    "node": "Install Node.js 20.9 or newer from https://nodejs.org/ and open a new terminal.",
    "pnpm": "Run 'corepack enable' (it comes with Node.js), then open a new terminal.",
}
# Environment variables that hold credentials, by name. The API gets them; the
# install, the build and the web server do not.
_CREDENTIAL = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)$|^(ANTHROPIC|AWS|AZURE)_"
)
# The installers' own, for a private package registry.
_INSTALLER_PREFIXES = ("UV_", "NPM_", "PNPM_", "COREPACK_")
# What Windows reports for a process that Ctrl+C ended.
_WINDOWS_CTRL_C_EXIT = 0xC000013A


class LaunchError(Exception):
    """Something the user can act on. Printed without a traceback."""


def say(message: str) -> None:
    print(f"[verdict] {message}", flush=True)


# --------------------------------------------------------------------------- #
# Checks                                                                      #
# --------------------------------------------------------------------------- #


def _port(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
        raise argparse.ArgumentTypeError("a port is a number from 1 to 65535")
    return int(value)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="uv run scripts/run.py",
        description="Install, build and run Verdict on 127.0.0.1.",
        allow_abbrev=False,
    )
    parser.add_argument("--api-port", type=_port, default=DEFAULT_API_PORT, help="default 8080")
    parser.add_argument("--web-port", type=_port, default=DEFAULT_WEB_PORT, help="default 3000")
    args = parser.parse_args(argv)
    if args.api_port == args.web_port:
        parser.error("--api-port and --web-port must differ")
    return args


def check_node_version(text: str) -> None:
    match = re.match(r"v([0-9]+)\.([0-9]+)\.", text.strip())
    if not match or (int(match[1]), int(match[2])) < MIN_NODE:
        found = text.strip()[:40] or "an unreadable version"
        raise LaunchError(f"Node.js 20.9 or newer is needed, found {found}.")


def _node_version(node: str) -> str:
    try:
        done = subprocess.run(
            [node, "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout


def find_tools(
    which: Callable[[str], str | None] = shutil.which,
    node_version: Callable[[str], str] = _node_version,
) -> dict[str, str]:
    tools: dict[str, str] = {}
    for name, how in _HOW_TO_INSTALL.items():
        path = which(name)
        if path is None:
            raise LaunchError(f"'{name}' was not found on PATH. {how}")
        tools[name] = path
    check_node_version(node_version(tools["node"]))
    return tools


def _port_is_taken(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(1)
        if probe.connect_ex((HOST, port)) == 0:
            return True
    with socket.socket() as probe:
        # Elsewhere this only skips connections still closing from the last run.
        # On Windows it would let the bind succeed on a port that is in use.
        if os.name != "nt":
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((HOST, port))
        except OSError:
            return True
    return False


def check_ports(api_port: int, web_port: int) -> None:
    for port, flag in ((api_port, "--api-port"), (web_port, "--web-port")):
        if _port_is_taken(port):
            raise LaunchError(
                f"Port {port} on {HOST} is in use or reserved. Stop the program that "
                f"holds it, or choose another with {flag}."
            )


# --------------------------------------------------------------------------- #
# Environment                                                                 #
# --------------------------------------------------------------------------- #


class Envs(NamedTuple):
    api: dict[str, str]
    install: dict[str, str]
    web: dict[str, str]


def child_envs(base: Mapping[str, str], api_port: int, web_port: int) -> Envs:
    # VIRTUAL_ENV is this script's own, and would confuse the API's `uv`.
    api = {k: v for k, v in base.items() if k != "VIRTUAL_ENV"}
    if web_port != DEFAULT_WEB_PORT:
        api["ALLOWED_ORIGINS"] = json.dumps(
            [f"http://localhost:{web_port}", f"http://{HOST}:{web_port}"]
        )
        api["WEB_URL"] = f"http://{HOST}:{web_port}"
    # The web side and its install scripts have no use for the API's keys.
    install = {
        k: v
        for k, v in api.items()
        if k != "NODE_ENV"
        and (k.upper().startswith(_INSTALLER_PREFIXES) or not _CREDENTIAL.search(k.upper()))
    }
    install["NEXT_TELEMETRY_DISABLED"] = "1"
    web = {k: v for k, v in install.items() if not _CREDENTIAL.search(k.upper())}
    web |= {"NODE_ENV": "production", "VERDICT_API_URL": f"http://{HOST}:{api_port}"}
    return Envs(api, install, web)


# --------------------------------------------------------------------------- #
# Processes                                                                   #
# --------------------------------------------------------------------------- #


def _join_kill_on_close_job() -> object:
    """Windows: put this process in a job that ends every process in it when the
    last handle closes. Children are born into the job, so nothing outlives the
    launcher, even if it is killed outright. The handle is never closed by hand.
    """
    import ctypes
    from ctypes import wintypes

    class _Basic(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _Extended(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _Basic),
            ("IoInfo", ctypes.c_ulonglong * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kill_on_job_close = 0x2000
    extended_limit_information = 9

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    limits = _Extended()
    limits.BasicLimitInformation.LimitFlags = kill_on_job_close
    job = kernel32.CreateJobObjectW(None, None)
    if not (
        job
        and kernel32.SetInformationJobObject(
            job, extended_limit_information, ctypes.byref(limits), ctypes.sizeof(limits)
        )
        and kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess())
    ):
        raise LaunchError(
            f"Windows refused a job object (error {ctypes.get_last_error()}), so the "
            "servers could not be cleaned up reliably."
        )
    return job


def uv_ancestor(pid: int, table: Mapping[int, tuple[int, str]]) -> int | None:
    """The ``uv`` that runs this Python process, from ``{pid: (parent, name)}``.
    Only other Python processes (a venv's launcher) may lie between."""
    seen = {pid}
    while pid in table:
        pid = table[pid][0]
        if pid in seen or pid not in table:
            return None
        seen.add(pid)
        name = table[pid][1].lower()
        if name == "uv.exe":
            return pid
        if name != "python.exe":
            return None
    return None


def _process_table() -> dict[int, tuple[int, str]]:
    """Windows: every process as ``{pid: (parent, executable name)}``."""
    import ctypes
    from ctypes import wintypes

    class _Entry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    snapshot = kernel32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    if snapshot == wintypes.HANDLE(-1).value:
        return {}
    table: dict[int, tuple[int, str]] = {}
    entry = _Entry()
    entry.dwSize = ctypes.sizeof(entry)
    try:
        more = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            table[entry.th32ProcessID] = (entry.th32ParentProcessID, entry.szExeFile)
            more = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return table


def exit_when_process_ends(pid: int) -> bool:
    """Windows: end this process when ``pid`` ends. False if it cannot be
    watched. The job object then ends every child of this process."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return False

    def wait() -> None:
        if kernel32.WaitForSingleObject(handle, 0xFFFFFFFF) == 0:  # INFINITE
            with contextlib.suppress(OSError):
                say("The uv process that started Verdict was ended. Stopping.")
            os._exit(1)

    threading.Thread(target=wait, daemon=True).start()
    return True


class Supervisor:
    """Starts processes and makes sure none of them is left behind."""

    def __init__(self) -> None:
        self._job = _join_kill_on_close_job() if os.name == "nt" else None
        self._processes: list[subprocess.Popen] = []

    def start(
        self, command: list[str], cwd: Path, env: Mapping[str, str] | None
    ) -> subprocess.Popen:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            # POSIX: a group of its own, so that stop() can end all of it.
            start_new_session=os.name != "nt",
        )
        self._processes.append(process)
        return process

    def run_step(self, name: str, command: list[str], cwd: Path, env: Mapping[str, str]) -> None:
        say(f"{name} ...")
        process = self.start(command, cwd, env)
        while process.poll() is None:
            time.sleep(0.1)
        if process.returncode != 0:
            _wait_for_ctrl_c(process.returncode)
            raise LaunchError(
                f"'{name}' failed with exit code {process.returncode}; see the output above."
            )

    @staticmethod
    def _running(process: subprocess.Popen) -> bool:
        exited = process.poll() is not None
        if os.name == "nt":
            return not exited
        try:
            os.killpg(process.pid, 0)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    @staticmethod
    def _signal_group(process: subprocess.Popen, number: int) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, number)

    def stop(self, grace: float = 8) -> None:
        # A second Ctrl+C must not interrupt the cleanup.
        _set_signals(signal.SIG_IGN)
        if os.name != "nt":
            # On Windows the console has already sent Ctrl+C to every child.
            for process in self._processes:
                self._signal_group(process, signal.SIGTERM)
        deadline = time.monotonic() + grace
        while any(map(self._running, self._processes)) and time.monotonic() < deadline:
            time.sleep(0.1)
        for process in self._processes:
            if os.name != "nt":
                self._signal_group(process, signal.SIGKILL)
            elif process.poll() is None:
                # What it started goes with the job when this process exits.
                process.kill()
        for process in self._processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                say(f"process {process.pid} did not stop")


def _set_signals(handler) -> None:
    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), handler)


def _wait_for_ctrl_c(returncode: int) -> None:
    """Ctrl+C reaches the children too, and one may exit before our own handler
    has run. Give it that moment, so it is not reported as a failure."""
    if returncode == _WINDOWS_CTRL_C_EXIT:
        raise KeyboardInterrupt
    time.sleep(0.5)


def wait_healthy(name: str, url: str, process, timeout: float = START_TIMEOUT_SECONDS) -> None:
    # No proxy: an HTTP_PROXY in the environment must not see local requests.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while True:
        code = process.poll()
        if code is not None:
            _wait_for_ctrl_c(code)
            raise LaunchError(
                f"The {name} exited with code {code} while starting; see the output above."
            )
        try:
            with opener.open(url, timeout=5) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise LaunchError(f"The {name} did not answer at {url} within {timeout:.0f} s.")
        time.sleep(0.3)


# --------------------------------------------------------------------------- #
# Run                                                                         #
# --------------------------------------------------------------------------- #


def _serve(supervisor: Supervisor, tools: dict[str, str], envs: Envs, args) -> None:
    supervisor.run_step(
        "Installing the API from uv.lock",
        [tools["uv"], "sync", "--inexact", "--locked", "--extra", "yara"],
        API_DIR,
        envs.install,
    )
    supervisor.run_step(
        "Installing the web app from pnpm-lock.yaml",
        [tools["pnpm"], "install", "--frozen-lockfile"],
        ROOT,
        envs.install,
    )
    supervisor.run_step(
        "Building the web app",
        [tools["node"], str(NEXT_BIN), "build"],
        WEB_DIR,
        envs.web,
    )

    # The build takes a while: something else may have taken a port since.
    check_ports(args.api_port, args.web_port)
    say("Starting the API and the web app ...")
    api = supervisor.start(
        [tools["uv"], "run", "--no-sync", "python", "run.py", "--port", str(args.api_port)],
        API_DIR,
        envs.api,
    )
    wait_healthy("API", f"http://{HOST}:{args.api_port}/health", api)
    web = supervisor.start(
        [tools["node"], str(NEXT_BIN), "start", "-H", HOST, "--port", str(args.web_port)],
        WEB_DIR,
        envs.web,
    )
    wait_healthy("web app", f"http://{HOST}:{args.web_port}/analyze", web)

    say(f"Ready: http://{HOST}:{args.web_port}")
    say("Press Ctrl+C to stop.")
    servers = (("API", api), ("web app", web))
    while True:
        for name, process in servers:
            if process.poll() is not None:
                _wait_for_ctrl_c(process.returncode)
                raise LaunchError(f"The {name} stopped with code {process.returncode}.")
        time.sleep(0.3)


def _interrupt(number, frame) -> None:
    raise KeyboardInterrupt


def _is_windows() -> bool:
    return os.name == "nt"


def _prepare_signals() -> None:
    if _is_windows():
        import ctypes

        # A parent may have switched Ctrl+C off for its children; switch it back on.
        ctypes.WinDLL("kernel32").SetConsoleCtrlHandler(None, False)
    _set_signals(_interrupt)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    _prepare_signals()

    supervisor = None
    interrupted = False
    try:
        tools = find_tools()
        check_ports(args.api_port, args.web_port)
        supervisor = Supervisor()
        # Ending only the outer "uv run" (from Task Manager, say) would otherwise
        # leave both servers running.
        if os.name == "nt" and (uv := uv_ancestor(os.getpid(), _process_table())):
            exit_when_process_ends(uv)
        _serve(supervisor, tools, child_envs(os.environ, args.api_port, args.web_port), args)
    except KeyboardInterrupt:
        interrupted = True
        say("Stopping ...")
        return 0
    except (LaunchError, OSError) as error:
        say(f"Error: {error}")
        return 1
    finally:
        if supervisor is not None:
            # Windows: after Ctrl+C the children are stopping by themselves. After an
            # error nothing told them to. Elsewhere stop() signals them itself.
            supervisor.stop(grace=8 if interrupted or not _is_windows() else 0)
            say("Stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
