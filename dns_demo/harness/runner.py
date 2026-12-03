"""Runs one full attack scenario by wiring every module onto one RealFabric.

Steps: malware pins the client's source port, then the victim is driven
through repeated lookups while the attacker floods spoofed replies at every
query, until a forged reply is accepted (or rejected by the defense). Finally
the victim looks the name up again after the attack, which shows what the
cache now holds.

simulate() does the work and reports each step through an optional emit
callback (used by the visualizer); run() prints a report for the command line.
"""
import time
from types import SimpleNamespace

from .config import Config, FULL_TXID_SPACE
from ..fabric.fabric import RealFabric
from ..resolver.resolver import MockResolver, LEGIT_IP, RESOLVER_IP
from ..client.cache import DnsCache
from ..client.stub import ClientStub, LookupRejected, CLIENT_IP
from ..attacker.malware import MalwareAgent
from ..attacker.attacker import OffPathAttacker, ATTACKER_IP
from ..defense.detector import Detector
from ..defense.mitigator import Mitigator


def _no_emit(type_, **data):
    pass


class _GuardedCache:
    """DnsCache wrapper that lets the Mitigator veto writes.

    The client is unchanged and still calls get()/put(); under attack an
    unverified answer is dropped before it reaches the cache. Without a
    mitigator it is a plain pass-through.
    """

    def __init__(self, cache: DnsCache, mitigator=None, emit=_no_emit):
        self._cache = cache
        self._mitigator = mitigator
        self._emit = emit
        self.withheld = 0

    def get(self, qname):
        return self._cache.get(qname)

    def put(self, qname, ip, ttl):
        if self._mitigator is not None:
            response = SimpleNamespace(qname=qname, answer_ip=ip, ttl=ttl)
            if not self._mitigator.dont_cache_until_verified(response):
                self.withheld += 1
                self._emit("cache_write_withheld", qname=qname, ip=ip, ttl=ttl)
                return
        self._cache.put(qname, ip, ttl)
        self._emit("cache_write", qname=qname, ip=ip, ttl=ttl, poisoned=(ip == ATTACKER_IP))

    def flush(self):
        self._cache.flush()
        self._emit("cache_flush")


def simulate(cfg: Config, emit=None, progress=None) -> dict:
    """Run the scenario. emit(type, **data) receives every event; progress, if
    given, is a dict updated with lookups and guesses after each lookup."""
    out = emit or _no_emit
    state = {"attempt": 0, "phase": "attack", "purpose": "lookup",
             "attack_active": False, "in_flood": False, "tripped": False,
             "guesses": 0}

    def ev(type_, **data):
        data.setdefault("attempt", state["attempt"])
        data.setdefault("phase", state["phase"])
        out(type_, **data)

    fabric = RealFabric(rtt_ms=cfg.rtt_ms, attacker_pps=cfg.attacker_pps)
    MockResolver(fabric)

    # The detector must subscribe before the malware reserves ports, so its
    # baseline is the full port table.
    detector = mitigator = None
    if cfg.defense_on:
        detector = Detector()
        detector.subscribe(fabric)
        mitigator = Mitigator(detector)

    cache = _GuardedCache(DnsCache(), mitigator, emit=ev)
    # max_rounds=1: each resolve() is one getaddrinfo call; the loop below is
    # the malware triggering it again after every aborted lookup.
    client = ClientStub(fabric, cache, source_port=cfg.source_port,
                        txid_space=cfg.txid_space, max_rounds=1)
    malware = MalwareAgent(fabric)
    attacker = OffPathAttacker(fabric, txid_space=cfg.txid_space)

    def verifier(qname, candidate):
        if not detector.attack_detected():
            return candidate
        ev("verify_start", candidate=candidate, lookups=mitigator.verify_lookups)
        state["purpose"] = "verify"
        try:
            ip = mitigator.verify_answer(client, qname, candidate)
        finally:
            state["purpose"]