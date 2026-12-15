import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from decoder import decode
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "build/tw_verify"

LOGS = {
    "/api/telemetry": ROOT / "evidence/phase2b_cs_tw.log",
    "/api/tampered": ROOT / "evidence/phase2b_tampered.log"
}

def analyse(path):
    anchor = os.environ.get("CS_EXPECTED_ANCHOR")
    if not anchor or not re.fullmatch(r"[0-9a-f]{64}", anchor):
        raise ValueError("Set CS_EXPECTED_ANCHOR to an independently retained final log anchor")
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / "snapshot.log"
        snapshot.write_bytes(path.read_bytes())

        result = subprocess.run(
            [str(VERIFIER), str(snapshot), "--anchor", anchor],
            capture_output=True,
            text=True,
            timeout=10
        )

        integrity = {
            "verified": result.returncode == 0,
            "anchor_required": True,
            "exit_code": result.returncode,
            "message": result.stdout.strip(),
            "notice": result.stderr.strip()
        }

        if result.returncode != 0:
            return {
                "integrity": integrity,
                "events": []
            }

        events = decode(snapshot)

    decisions = [
        e for e in events
        if e["type"] == "DECISION"
    ]

    rejected = [
        e for e in decisions
        if e["verdict"] == 1 and e["reason"] != "ACT_UNCONFIRMED"
    ]

    counterfactuals = [
        e for e in events
        if e["type"] == "COUNTERFACTUAL" and e["reason"] != "ACT_UNCONFIRMED"
    ]

    return {
        "integrity": integrity,
        "summary": {
            "records": len(events),
            "logged_decisions": len(decisions),
            "logged_accepted": sum(
                e["verdict"] == 0 for e in decisions
            ),
            "logged_rejected": len(rejected),
            "unknown_execution": sum(e["reason"] == "ACT_UNCONFIRMED" for e in decisions),
            "flagged": sum(
                e["reason"] == "FLAGGED"
                for e in decisions
            ),
            "watchdog_trips": sum(
                e["type"] == "WATCHDOG_TRIP"
                for e in events
            ),
            "counterfactuals": len(counterfactuals),
            "simulated_hazards": sum(
                e["x0"] != 0 for e in counterfactuals
            ),
            "rejection_reasons": dict(
                Counter(e["reason"] for e in rejected)
            )
        },
        "events": events
    }

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            path = urlsplit(self.path).path

            if path == "/":
                body = (ROOT / "dashboard/index.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            elif path in LOGS:
                data = analyse(LOGS[path])

            elif path == "/api/status":
                data = {
                    "project": "ChronoShield V4.0",
                    "status": "Backend online",
                    "mode": "Recorded QNX telemetry",
                    "endpoints": list(LOGS)
                }
            else:
                self.send_error(404)
                return

            body = json.dumps(
                data, allow_nan=False
            ).encode()

            self.send_response(200)
            self.send_header(
                "Content-Type", "application/json"
            )
            self.send_header(
                "Content-Length", str(len(body))
            )
            self.end_headers()
            self.wfile.write(body)

        except Exception as exc:
            print("Dashboard error:", exc)
            self.send_error(500, "Telemetry unavailable; check server console")

if __name__ == "__main__":
    print("ChronoShield V4.0 Backend")
    print("http://localhost:8080")
    ThreadingHTTPServer(
        ("127.0.0.1", 8080), Handler
    ).serve_forever()


