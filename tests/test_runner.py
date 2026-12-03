"""Tests for harness/runner.py: verdicts, guess counting and the verification flow.

A small TXID space keeps each run to a handful of lookups.
"""
import random

from dns_demo.harness.config import Config
from dns_demo.harness.runner import simulate, run
from dns_demo.attacker.attacker import ATTACKER_IP
from dns_demo.resolver.resolver import LEGIT_IP


def _simulate(defense, seed=1, **kw):
    random.seed(seed)
    events = []
    summary = simulate(Config(defense_on=defense, txid_space=16, **kw),
                       emit=lambda t, **d: events.append({"type": t, **d}))
    return summary, events


def test_no_defense_poisons_the_cache():
    s, _ = _simulate(defense=False)
    assert s["verdict"] == "CACHE POISONED"
    assert s["final_ip"] == ATTACKER_IP
    assert s["later_ip"] == ATTACKER_IP      # later visit is served from the poisoned cache


def test_defense_rejects_forgery_and_caches_real_answer():
    s, events = _simulate(defense=True)
    assert s["verdict"] == "ATTACK BLOCKED"
    assert s["rejected"] == ATTACKER_IP
    assert s["final_ip"] == LEGIT_IP
    assert s["detected"]
    types = [e["type"] for e in events]
    assert "verify_start" in types and "verify_result" in types and "lookup_rejected" in types


def test_guesses_count_actual_spoofed_replies():
    for defense in (False, True):
        s, events = _simulate(defense=defense)
        assert s["guesses"] == sum(e["type"] == "spoofed_reply" for e in events)


def test_verification_queries_are_flooded_too():
    _, events = _simulate(defense=True)
    verify_queries = [e for e in events if e["type"] == "query" and e["purpose"] == "verify"
                      and e["phase"] == "attack"]
    verify_floods = [e for e in events if e["type"] == "flood_start" and e["purpose"] == "verify"]
    assert verify_queries and len(verify_floods) == len(verify_queries)


def test_no_flood_after_the_attack():
    _, events = _simulate(defense=True)
    later = [e for e in events if e.get("phase") == "later"]
    assert later and not any(e["type"] == "spoofed_reply" for e in later)


def test_inconclusive_when_attempts_run_out():
    # Seed 0's first TXID is outside the 5 guessed values, so one lookup misses.
    s, _ = _simulate(defense=False, seed=0, max_attempts=1)
    assert s["verdict"] == "INCONCLUSIVE"
    assert s["final_ip"] == LEGIT_IP             # with no flood, the later visit gets the real answer


def test_run_prints_verdict(capsys):
    random.seed(1)
    r = run(Config(txid_space=16))
    out = capsys.readouterr().out
    assert r["verdict"] in out.splitlines()[-1]
    assert "spoofed guesses" in out
