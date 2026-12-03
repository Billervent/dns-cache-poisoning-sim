"""Local web server for the demo page (standard library only, works offline).

    python -m viz.server            # then open http://localhost:8000

GET /             the page
GET /api/run      runs the simulation and returns its recorded events as JSON
                  params: mode=demo|full defense=0|1 txid_space=256 rtt=20
                          pps=10000 max_attempts=5000 seed=<int>
                  mode=full uses the real 65536 TXID space and records only
                  the first and final lookups in detail
GET /api/progress lookups and guesses so far for the run in progress
GET /api/config   default TXID spaces for the scaled and full modes (page labels)

Numeric parameters are clamped to sensible ranges so a public deployment cannot
be tied up by one extreme request. Set HOST=0.0.0.0 to accept outside
connections (e.g. on a hosting service); the default listens on this machine only.
"""
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dns_demo.harness.config import Config, full_txid   # noqa: E402
from viz.trace import run_traced              # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_LOCK = threading.Lock()     # one run at a time: the sim seeds global random
PROGRESS = {"running": False, "lookups": 0, "guesses": 0, "started": None, "mode": None}


def _clamp(q, key, default, lo, hi):
    return max(lo, min(hi, int(q.get(key, default))))


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if u.path == "/api/config":
            body = {"scaled_txid_space": Config().txid_space,
                    "full_txid_space": full_txid(Config()).txid_space}
            return self._send(200, json.dumps(body).encode(), "application/json")
        if u.path == "/api/progress":
            p = dict(PROGRESS)
            p["elapsed_s"] = round(time.monotonic() - p["started"], 1) if p["started"] else 0
            return self._send(200, json.dumps(p).encode(), "application/json")
        if u.path == "/api/run":
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            mode = q.get("mode", "demo")
            try:
                if mode not in ("demo", "full"):
                    raise ValueError(mode)
                cfg = Config(defense_on=q.get("defense") == "1",
                             rtt_ms=_clamp(q, "rtt", 20, 1, 1000),
                             attacker_pps=_clamp(q, "pps", 10000, 100, 100000),
                             txid_space=_clamp(q, "txid_space", 256, 2, 65536),
                             max_attempts=_clamp(q, "max_attempts", 5000, 1, 100000))
                if mode == "full":
                    cfg = full_txid(cfg)
                seed = int(q["seed"]) if q.get("seed") else None
            except ValueError:
                return self._send(400, b'{"error":"bad parameter"}', "application/json")
            with RUN_LOCK:
                PROGRESS.update(running=True, lookups=0, guesses=0,
                                started=time.monotonic(), mode=mode)
                try:
                    result = run_traced(cfg, seed, detail="ends" if mode == "full" else "all",
                                        progress=PROGRESS)
                finally:
                    PROGRESS["running"] = False
            result["mode"] = mode
            return self._send(200, json.dumps(result).encode(), "application/json")
        self._send(404, b"not found", "text/plain")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 8000))
    print(f"DNS poisoning visualizer on http://{'localhost' if host == '127.0.0.1' else host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
