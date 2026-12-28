"""Stand-in for Splunk's search API, on localhost, that runs Test-LabGuest.ps1 against itself."""

import base64
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs


class Handler(BaseHTTPRequestHandler):
    asked = 0

    def do_POST(self) -> None:
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        query = form["search"][0]
        user = base64.b64decode(self.headers["Authorization"].split()[1]).decode()
        times = f"{form['earliest_time'][0]} {form['latest_time'][0]}"
        row = {"preview": False, "result": {"echo": query, "user": user, "times": times}}
        lines = [row, {**row, "lastrow": True}]
        if query == "search none":
            lines = [{"preview": False, "lastrow": True}]
        if query == "search bad":
            lines = [{"messages": [{"type": "FATAL", "text": "broken"}]}]
        refuse = query == "search deny" or user.startswith("wrong:")
        if query == "search index=main | head 1":  # as if still starting
            Handler.asked += 1
            refuse = refuse or Handler.asked <= 2
        self.send_response(401 if refuse else 200)
        self.end_headers()
        self.wfile.write("\n".join(json.dumps(x) for x in lines).encode())

    def log_message(self, *args: object) -> None:
        pass


server = HTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
sys.exit(subprocess.run(
    ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
     "-File", str(Path(__file__).with_name("Test-LabGuest.ps1")),
     "-Server", f"http://127.0.0.1:{server.server_port}"],
).returncode)
