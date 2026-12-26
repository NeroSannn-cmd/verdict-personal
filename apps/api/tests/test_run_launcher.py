"""The one-command run (``scripts/run.py``) and what it relies on."""

from __future__ import annotations

import importlib.util
import os
import re
import socket
import subprocess
import sys
import textwrap
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import run as api_run
from verdict_api.config import Settings

ROOT = Path(__file__).resolve().parents[3]
LAUNCHER = ROOT / "scripts" / "run.py"


def _load():
    spec = importlib.util.spec_from_file_location("verdict_launcher", LAUNCHER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load()


# --- arguments --------------------------------------------------------------- #


def test_default_and_chosen_ports():
    args = launcher.parse_args([])
    assert (args.api_port, args.web_port) == (8080, 3000)
    args = launcher.parse_args(["--api-port", "1", "--web-port", "65535"])
    assert (args.api_port, args.web_port) == (1, 65535)


@pytest.mark.parametrize(
    "argv",
    [
        ["--api-port", "0"],
        ["--web-port", "65536"],
        ["--web-port", "-1"],
        ["--api-port", "80; echo x"],
        ["--api-port", "5000", "--web-port", "5000"],
        ["--host", "0.0.0.0"],
    ],
)
def test_bad_arguments_are_refused(argv):
    with pytest.raises(SystemExit) as stop:
        launcher.parse_args(argv)
    assert stop.value.code == 2


def test_api_server_takes_a_port_but_never_a_host(monkeypatch):
    seen = {}
    monkeypatch.setattr(api_run.uvicorn, "run", lambda app, **kw: seen.update(kw))
    api_run.main([])
    assert (seen["host"], seen["port"]) == ("127.0.0.1", 8080)
    api_run.main(["--port", "8123"])
    assert (seen["host"], seen["port"]) == ("127.0.0.1", 8123)
    with pytest.raises(SystemExit):
        api_run.main(["--host", "0.0.0.0"])


# --- prerequisites ----------------------------------------------------------- #


@pytest.mark.parametrize("version", ["v20.9.0", "v20.10.0", "v24.15.0\n"])
def test_supported_node_versions(version):
    launcher.check_node_version(version)


@pytest.mark.parametrize("version", ["v20.8.9", "v18.20.0", "", "node", "v20"])
def test_old_or_unreadable_node_versions(version):
    with pytest.raises(launcher.LaunchError, match="20.9"):
        launcher.check_node_version(version)


@pytest.mark.parametrize("missing", ["uv", "node", "pnpm"])
def test_a_missing_tool_is_named_with_what_to_do(missing):
    def which(name):
        return None if name == missing else f"/bin/{name}"

    with pytest.raises(launcher.LaunchError) as error:
        launcher.find_tools(which=which, node_version=lambda path: "v24.0.0")
    assert f"'{missing}' was not found" in str(error.value)
    assert "Install" in str(error.value) or "corepack enable" in str(error.value)


def test_all_tools_found():
    tools = launcher.find_tools(which=lambda n: f"/bin/{n}", node_version=lambda p: "v24.0.0")
    assert tools == {"uv": "/bin/uv", "node": "/bin/node", "pnpm": "/bin/pnpm"}


# --- ports ------------------------------------------------------------------- #


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_free_ports_pass():
    launcher.check_ports(_free_port(), _free_port())


@pytest.mark.parametrize("busy, flag", [(0, "--api-port"), (1, "--web-port")])
def test_a_busy_port_is_named_with_the_flag_to_change_it(busy, flag):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        ports = [_free_port(), _free_port()]
        ports[busy] = taken.getsockname()[1]
        with pytest.raises(launcher.LaunchError) as error:
            launcher.check_ports(*ports)
    assert str(ports[busy]) in str(error.value) and flag in str(error.value)


# --- environment ------------------------------------------------------------- #


def test_web_side_gets_no_keys_and_no_telemetry():
    base = {
        "PATH": "p",
        "ANTHROPIC_API_KEY": "synthetic",
        "otx_api_key": "synthetic",
        "VERDICT_API_URL": "http://example.com",
        "NODE_ENV": "development",
        "VIRTUAL_ENV": "v",
    }
    envs = launcher.child_envs(base, 8123, 3123)
    for env in (envs.install, envs.web, envs.api):
        assert "VIRTUAL_ENV" not in env and env["PATH"] == "p"
    for env in (envs.install, envs.web):
        assert not [k for k in env if k.upper().endswith("_API_KEY")]
        assert env["NEXT_TELEMETRY_DISABLED"] == "1"
    # NODE_ENV=production during the install would skip the build tools.
    assert "NODE_ENV" not in envs.install
    assert envs.web["NODE_ENV"] == "production"
    assert envs.web["VERDICT_API_URL"] == "http://127.0.0.1:8123"
    assert envs.api["ANTHROPIC_API_KEY"] == "synthetic"


def test_another_web_port_is_allowed_by_the_api():
    envs = launcher.child_envs({}, 8080, 3123)
    assert envs.api["ALLOWED_ORIGINS"] == '["http://localhost:3123", "http://127.0.0.1:3123"]'
    assert "ALLOWED_ORIGINS" not in launcher.child_envs({}, 8080, 3000).api
    assert envs.api["VERDICT_WEB_URL"] == "http://127.0.0.1:3123"
    assert "VERDICT_WEB_URL" not in launcher.child_envs({}, 8080, 3000).api


# --- health ------------------------------------------------------------------ #


class _Running:
    def poll(self):
        return None


class _Exited:
    def poll(self):
        return 3


class _Handler(BaseHTTPRequestHandler):
    status = 200

    def do_GET(self):
        self.send_response(self.status)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    _Handler.status = 200
    yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    httpd.shutdown()
    httpd.server_close()


def test_healthy_server_passes_even_with_a_proxy_set(server, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://203.0.113.1:9")
    launcher.wait_healthy("web", server, _Running(), timeout=5)


def test_unhealthy_server_times_out(server):
    _Handler.status = 500
    with pytest.raises(launcher.LaunchError, match="did not answer"):
        launcher.wait_healthy("web", server, _Running(), timeout=1)


def test_a_process_that_exits_is_reported_at_once():
    started = time.monotonic()
    with pytest.raises(launcher.LaunchError, match="exited with code 3"):
        launcher.wait_healthy("API", "http://127.0.0.1:9/", _Exited(), timeout=30)
    assert time.monotonic() - started < 5


# --- no orphans -------------------------------------------------------------- #


def _alive(pid: int) -> bool:
    if os.name == "nt":
        out = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True
        ).stdout
        return re.search(rf"\b{pid}\b", out) is not None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _gone(pid: int) -> bool:
    deadline = time.monotonic() + 10
    while _alive(pid):
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


# A launcher that starts a child, which starts a grandchild. Both sleep.
_DRIVER = """
import importlib.util, sys, time
from pathlib import Path

spec = importlib.util.spec_from_file_location("verdict_launcher", sys.argv[1])
launcher = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = launcher
spec.loader.exec_module(launcher)

child = (
    "import subprocess, sys, time\\n"
    "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\\n"
    "open(sys.argv[1], 'w').write(str(p.pid))\\n"
    "time.sleep(float(sys.argv[2]))\\n"
)
pidfile, mode, child_life = sys.argv[2], sys.argv[3], sys.argv[4]
supervisor = launcher.Supervisor()
proc = supervisor.start([sys.executable, "-c", child, pidfile, child_life], Path.cwd(), None)
while not Path(pidfile).exists() or not Path(pidfile).read_text():
    time.sleep(0.05)
if child_life == "0":
    proc.wait()
print(proc.pid, flush=True)
if mode == "stop":
    supervisor.stop(grace=1)
else:
    time.sleep(120)
"""


def _drive(tmp_path: Path, mode: str, child_life: str):
    pidfile = tmp_path / "grandchild.pid"
    driver = tmp_path / "driver.py"
    driver.write_text(textwrap.dedent(_DRIVER), encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, str(driver), str(LAUNCHER), str(pidfile), mode, child_life],
        stdout=subprocess.PIPE,
        text=True,
    )
    child = int(process.stdout.readline())
    return process, child, int(pidfile.read_text())


@pytest.mark.parametrize("child_life", ["120", "0"], ids=["child running", "child gone"])
def test_stop_ends_the_child_and_its_own_children(tmp_path, child_life):
    driver, child, grandchild = _drive(tmp_path, "stop", child_life)
    assert driver.wait(timeout=30) == 0
    assert _gone(child) and _gone(grandchild)


@pytest.mark.skipif(os.name != "nt", reason="only a Windows job object survives a hard kill")
def test_killing_the_launcher_outright_leaves_nothing(tmp_path):
    driver, child, grandchild = _drive(tmp_path, "wait", "120")
    assert _alive(child) and _alive(grandchild)
    # The venv's python.exe is a stub around the real one, so end the stub only:
    # the job must still take the rest down.
    driver.kill()
    driver.wait(timeout=30)
    assert _gone(child) and _gone(grandchild)


# --- .env.example ------------------------------------------------------------ #


def test_env_example_lists_every_setting_and_holds_no_value():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if line.strip()]
    assert all(line.startswith("#") for line in lines), "every line must be a comment"
    names = set(re.findall(r"^# ([A-Z_]+)=", text, re.MULTILINE))
    assert names == {name.upper() for name in Settings.model_fields}
    for name in names:
        if name.endswith("_API_KEY"):
            assert re.search(rf"^# {name}=$", text, re.MULTILINE), name


# --- how long shutdown waits ------------------------------------------------- #


@pytest.mark.parametrize(
    "ending, os_name, waits",
    [
        (KeyboardInterrupt(), "nt", True),
        # No signal reached the children, so there is nothing to wait for.
        (launcher.LaunchError("the API stopped"), "nt", False),
        # POSIX stop() signals them itself, so they get time either way.
        (launcher.LaunchError("the API stopped"), "posix", True),
    ],
)
def test_shutdown_waits_only_if_the_children_were_asked_to_stop(
    monkeypatch, ending, os_name, waits
):
    graces = []

    class _Supervisor:
        def stop(self, grace):
            graces.append(grace)

    def serve(*args):
        raise ending

    monkeypatch.setattr(launcher, "find_tools", lambda: {})
    monkeypatch.setattr(launcher, "check_ports", lambda *a: None)
    monkeypatch.setattr(launcher, "Supervisor", _Supervisor)
    monkeypatch.setattr(launcher, "_serve", serve)
    monkeypatch.setattr(launcher, "_prepare_signals", lambda: None)
    monkeypatch.setattr(launcher, "_is_windows", lambda: os_name == "nt")
    launcher.main([])
    assert (graces[0] > 0) is waits


# --- credentials under other names ------------------------------------------- #

_CREDENTIALS = [
    "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_ID",
    "GITHUB_TOKEN", "DB_PASSWORD", "MY_SECRET", "SIGNING_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
]
_ORDINARY = ["PATH", "HTTP_PROXY", "KEYBOARD_LAYOUT", "TOKENIZERS_PARALLELISM", "SSH_AUTH_SOCK"]


def test_web_side_gets_no_credential_under_any_usual_name():
    base = {name: "synthetic" for name in [*_CREDENTIALS, *_ORDINARY]}
    envs = launcher.child_envs(base, 8080, 3000)
    for env in (envs.install, envs.web):
        assert [n for n in _CREDENTIALS if n in env] == []
        assert [n for n in _ORDINARY if n not in env] == []
    assert [n for n in _CREDENTIALS if n not in envs.api] == []


def test_only_the_install_keeps_the_package_registry_tokens():
    base = {"NPM_TOKEN": "synthetic", "UV_INDEX_MIRROR_PASSWORD": "synthetic"}
    envs = launcher.child_envs(base, 8080, 3000)
    assert base.items() <= envs.install.items()
    assert not set(base) & set(envs.web)


# --- the uv that started the launcher ---------------------------------------- #


@pytest.mark.parametrize(
    "table,expected",
    [
        ({10: (9, "python.exe"), 9: (8, "uv.exe")}, 9),
        # through the venv's python.exe, which starts the real one
        ({10: (9, "python.exe"), 9: (8, "python.exe"), 8: (7, "UV.EXE")}, 8),
        # not started by uv: a uv further up is none of its business
        ({10: (9, "python.exe"), 9: (8, "pwsh.exe"), 8: (7, "uv.exe")}, None),
        ({10: (9, "python.exe")}, None),
        ({10: (10, "python.exe")}, None),
    ],
    ids=["direct", "trampoline", "shell", "gone", "loop"],
)
def test_finding_the_uv_that_runs_the_launcher(table, expected):
    assert launcher.uv_ancestor(10, table) == expected


@pytest.mark.skipif(os.name != "nt", reason="the watch is for Windows")
def test_the_launcher_ends_when_the_watched_process_is_killed():
    parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    script = textwrap.dedent(
        f"""
        import importlib.util, sys, time
        spec = importlib.util.spec_from_file_location("v", {str(LAUNCHER)!r})
        module = importlib.util.module_from_spec(spec)
        sys.modules["v"] = module
        spec.loader.exec_module(module)
        assert module.exit_when_process_ends({parent.pid})
        print("watching", flush=True)
        time.sleep(60)
        """
    )
    child = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "watching"
        assert child.poll() is None
        parent.kill()
        assert child.wait(timeout=10) == 1
    finally:
        for process in (parent, child):
            process.kill()
            process.wait()
