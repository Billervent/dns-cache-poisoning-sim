"""Recorded run of the simulation for the frontend.

Calls dns_demo.harness.runner.simulate() and records every event it emits, so
the page replays exactly what the command-line runner does.

run_traced(cfg, seed, detail, progress) -> {"events": [...], "summary": {...}}

detail="all" keeps every event. detail="ends" keeps the first and the final
lookup in full and replaces the lookups in between with one "lookups_skipped"
event, which keeps a full 16-bit run small enough to send to the page.
"""
import random
import threading
import time

from dns_demo.harness.config import Config
from dns_demo.harness.runner import simulate


class Recorder:
    def __init__(self, detail="all"):
        if detail not in ("all", "ends"):
            raise ValueError("detail must be 'all' or 'ends'")
        self.detail = detail
        self.events = []
        self._lock = threading.Lock()
        self._t0 = time.monotonic()
        self._buf = []            # events of the lookup in progress (detail="ends")
        self._skipped = {"count": 0, "guesses": 0, "first": None, "last": None}

    def emit(self, type_, **data):
        e = {"t_ms": round((time.monotonic() - self._t0) * 1000, 3), "type": type_, **data}
        with self._lock:
            if self.detail == "all":
                self._add(e)
                return
            if type_ == "lookup_start":
                self._close_lookup(final=False)
            in_lookup = data.get("attempt", 0) >= 1 and data.get("phase") == "attack" \
                and type_ != "verdict"
            if in_lookup:
                self._buf.append(e)
            else:
                self._close_lookup(final=True)
                self._add(e)

    def _add(self, e):
        e["seq"] = len(self.events)
        self.events.append(e)

    def _close_lookup(self, final):
        if not self._buf:
            return
        attempt = self._buf[0].get("attempt", 0)
        if final or attempt == 1:
            sk = self._skipped
            if final and sk["count"]:
                self._add({"t_ms": self._buf[0]["t_ms"], "type": "lookups_skipped",
                           "attempt": sk["last"], "phase": "attack", "count": sk["count"],
                           "first": sk["first"], "last": sk["last"],
                           "guesses": sk["guesses"]})
                sk["count"] = 0
            for e in self._buf:
                self._add(e)
        else:
            sk = self._skipped
            sk["count"] += 1
            sk["guesses"] += sum(1 for e in self._buf if e["type"] == "spoofed_reply")
            sk["first"] = sk["first"] or attempt
            sk["last"] = attempt
        self._buf = []

    def finish(self):
        with self._lock:
            self._close_lookup(final=True)


def run_traced(cfg: Config, seed=None, detail="all", progress=None) -> dict:
    if seed is not None:
        random.seed(seed)
    rec = Recorder(detail)
    summary = simulate(cfg, emit=rec.emit, progress=progress)
    rec.finish()
    return {"events": rec.events, "summary": summary}
