"""Tests for viz/trace.py and viz/server.py: recorded events and the JSON API."""
import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

from dns_demo.harness.config import Config
from viz.trace import run_traced
from viz.server import Handler


def test_trace_records_config_and_real_guess_count():
    r = run_traced(Config(txid_space=16), seed=1)
    ev = r["events"]
    assert [e["seq"] for e in ev] == list(range(len(ev)))
    start = ev[0]
    assert start["type"] == "start"
    assert start["config"]["max_wrong"] == 5
    assert start["config"]["real_txid_space"] == 65536
    assert r["summary"]["guesses"] == sum(e["type"] == "spoofed_reply" for e in ev)
    assert ev[-1]["type"] == "verdict"


def test_trace_includes_detector_threshold_and_reason_with_defense():
    r = run_traced(Config(txid_space=16, defense_on=True), seed=1)
    start = r["events"][0]
    assert start["config"]["wrong_txid_threshold"] == 10
    tripped = [e for e in r["events"] if e["type"] == "detector_tripped"]
    assert len(tripped) == 1 and tripped[0]["reason"].startswith("port-reservation")


def test_detail_ends_keeps_first_and_final_lookup_only():
    r = run_traced(Config(txid_space=256), seed=3, detail="ends")
    ev, attempts = r["events"], r["summary"]["attempts"]
    assert attempts > 2
    lookups = [e["attempt"] for e in ev if e["type"] == "lookup_start"]
    assert lookups == [1, attempts]
    skipped = [e for e in ev if e["type"] == "lookups_skipped"]
    assert len(skipped) == 1 and skipped[0]["count"] == attempts - 2
    shown = sum(e["type"] == "spoofed_reply" for e in ev)
    assert shown + skipped[0]["guesses"] == r["summary"]["guesses"]


def _serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_server_run_progress_and_bad_params():
    srv, base = _serve()
    try:
        with urllib.request.urlopen(base + "/api/run?txid_space=16&seed=1") as resp:
            data = json.load(resp)
        assert data["mode"] == "demo" and data["summary"]["verdict"] == "CACHE POISONED"
        with urllib.request.urlopen(base + "/api/progress") as resp:
            p = json.load(resp)
        assert p["running"] is False and p["lookups"] == data["summary"]["attempts"]
        try:
            urllib.request.urlopen(base + "/api/run?mode=nope")
            assert False, "expected HTTP 400"
        except urllib.error.HTTPError as e:
            assert e.code == 400
    finally:
        srv.shutdown()
