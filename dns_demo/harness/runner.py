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
            state["purpose"] = "lookup"
        ev("verify_result", candidate=candidate,
           answers=list(mitigator.last_answers), verified_ip=ip)
        return ip

    if mitigator is not None:
        client.verifier = verifier

    def check_detector():
        if detector and not state["tripped"] and detector.attack_detected():
            state["tripped"] = True
            ev("detector_tripped", reason=detector.reason)

    def on_packet(msg):
        base = {"src_ip": msg.src_ip, "dst_ip": msg.dst_ip,
                "src_port": msg.src_port, "dst_port": msg.dst_port,
                "txid": msg.txid, "qname": msg.qname}
        if not msg.is_response:
            ev("query", purpose=state["purpose"], **base)
            check_detector()
            if state["attack_active"] and msg.src_ip == CLIENT_IP:
                send_flood()
            return
        if state["in_flood"]:
            state["guesses"] += 1
            pending = client.pending_txid
            ev("spoofed_reply", answer_ip=msg.answer_ip, ttl=msg.ttl,
               txid_match=(pending is not None and msg.txid == pending),
               expected_txid=pending, **base)
        else:
            ev("resolver_reply", answer_ip=msg.answer_ip, ttl=msg.ttl, **base)
        check_detector()

    def send_flood():
        # Every query the client sends, including verification lookups, is
        # flooded: the malware reports each one to the attacker (worst case
        # for the defense). Only max_wrong replies matter, since the client
        # aborts after that many wrong ones.
        ev("client_pending", txid=client.pending_txid, max_wrong=client.max_wrong,
           purpose=state["purpose"])
        ev("flood_start", count=client.max_wrong, port=cfg.source_port,
           purpose=state["purpose"])
        state["in_flood"] = True
        try:
            attacker.flood(cfg.target, cfg.source_port, count=client.max_wrong)
        finally:
            state["in_flood"] = False

    fabric.observe(on_packet)
    return _run_attack(cfg, ev, state, fabric, detector, mitigator, cache,
                       client, malware, progress)


def _run_attack(cfg, ev, state, fabric, detector, mitigator, cache, client,
                malware, progress):
    total = len(fabric.free_ports())
    ev("start", config={
        "rtt_ms": cfg.rtt_ms, "attacker_pps": cfg.attacker_pps,
        "txid_space": cfg.txid_space, "real_txid_space": FULL_TXID_SPACE,
        "defense_on": cfg.defense_on, "target": cfg.target,
        "source_port": cfg.source_port, "max_attempts": cfg.max_attempts,
        "max_wrong": client.max_wrong,
        "wrong_txid_threshold": detector.wrong_txid_threshold if detector else None,
        "verify_lookups": mitigator.verify_lookups if mitigator else None},
       ips={"client": CLIENT_IP, "resolver": RESOLVER_IP,
            "attacker": ATTACKER_IP, "legit": LEGIT_IP})

    # Step 1: hold every ephemeral port but one, pinning the client's source port.
    malware.reserve_ports(keep_free=cfg.source_port)
    ev("ports_reserved", total=total, reserved=len(malware.reserved_ports),
       free=len(fabric.free_ports()), kept_free=cfg.source_port)

    # Steps 2-4: repeated lookups, each raced by a flood, until one reply is
    # accepted or the defense rejects one.
    t0 = time.monotonic()
    accepted = rejected = None
    attempts = 0
    state["attack_active"] = True
    while attempts < cfg.max_attempts:
        attempts += 1
        state["attempt"] = attempts
        ev("lookup_start", target=cfg.target)
        cache.flush()          # any local user can flush the Windows DNS cache to retry
        ip = error = None
        try:
            ip = malware.trigger(client, cfg.target)
        except LookupRejected as e:
            rejected = e.candidate_ip
            error = "rejected"
            ev("lookup_rejected", candidate=e.candidate_ip)
        except Exception as e:     # aborted after max_wrong wrong replies
            error = type(e).__name__
        ev("lookup_end", ip=ip, error=error, wrong_count=client.wrong_count)
        if progress is not None:
            progress.update(lookups=attempts, guesses=state["guesses"])
        if ip is not None:
            accepted = ip
            break
        if rejected is not None:
            break
        # The malware paces lookups so the flood stays within the attacker's
        # bandwidth; faster triggering would only get spoofs dropped.
        ahead = state["guesses"] / cfg.attacker_pps - (time.monotonic() - t0)
        if ahead > 0.02:
            time.sleep(ahead)
    state["attack_active"] = False
    attack_ms = (time.monotonic() - t0) * 1000

    # The victim visits the bank later, with no flood running. Wait a few RTTs
    # first so replies still in flight from the attack cannot interfere.
    time.sleep(3 * cfg.rtt_ms / 1000)
    state["phase"] = "later"
    from_cache = cache.get(cfg.target) is not None
    ev("later_visit_start", from_cache=from_cache)
    later_ip = later_error = None
    try:
        later_ip = client.resolve(cfg.target)
    except Exception as e:
        later_error = type(e).__name__
    ev("later_visit_end", ip=later_ip, from_cache=from_cache, error=later_error)

    final_ip = cache.get(cfg.target)
    poisoned = final_ip == ATTACKER_IP
    if poisoned:
        verdict = "CACHE POISONED"
    elif rejected is not None or accepted == ATTACKER_IP:
        verdict = "ATTACK BLOCKED"
    elif accepted is None:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "ATTACK FAILED"

    summary = {
        "verdict": verdict,
        "poisoned": poisoned,
        "attempts": attempts,
        "guesses": state["guesses"],
        "accepted": accepted,
        "rejected": rejected,
        "final_ip": final_ip,
        "later_ip": later_ip,
        "detected": bool(detector and detector.attack_detected()),
        "detector_reason": detector.reason if detector else None,
        "withheld": cache.withheld,
        "verify_rejected": mitigator.rejected if mitigator else 0,
        "defense_bypassed": bool(cfg.defense_on and poisoned),
        "elapsed_ms": attack_ms,
    }
    ev("verdict", **summary)
    return summary


def run(cfg: Config) -> dict:
    """Run one scenario and print a report; returns the summary dict."""
    r = simulate(cfg)
    print(f"target         : {cfg.target}")
    print(f"legit IP       : {LEGIT_IP}  (resolver)")
    print(f"attacker IP    : {ATTACKER_IP}  (where poisoning redirects)")
    print(f"TXID space     : {cfg.txid_space}  (real 16-bit field = {FULL_TXID_SPACE})")
    print(f"RTT / pps      : {cfg.rtt_ms} ms / {cfg.attacker_pps}")
    print(f"defense        : {'ON' if cfg.defense_on else 'off'}")
    print(f"victim lookups : {r['attempts']}")
    print(f"spoofed guesses: {r['guesses']}")
    accepted = r["accepted"] or r["rejected"]
    note = ""
    if r["rejected"]:
        note = "  <- forgery, rejected by verification"
    elif accepted == ATTACKER_IP:
        note = "  <- attacker's forgery"
    print(f"reply accepted : {accepted}{note}")
    if cfg.defense_on:
        state = f"TRIPPED ({r['detector_reason']})" if r["detected"] else "quiet"
        print(f"detector       : {state}")
        print(f"verify rejects : {r['verify_rejected']}")
        print(f"writes withheld: {r['withheld']}")
    print(f"later visit    : {r['later_ip']}")
    print(f"cached answer  : {r['final_ip']}")
    print(f"attack time    : {r['elapsed_ms']:.0f} ms (simulated, not real-world time)")
    print()
    v = r["verdict"]
    if v == "CACHE POISONED":
        print("CACHE POISONED" + ("  (the defense was bypassed)" if r["defense_bypassed"] else ""))
    elif v == "ATTACK BLOCKED":
        print("ATTACK BLOCKED  (forged answer failed verification; real answer cached later)"
              if r["final_ip"] == LEGIT_IP else "ATTACK BLOCKED  (forged answer kept out of the cache)")
    elif v == "INCONCLUSIVE":
        print(f"INCONCLUSIVE  (no guess landed within {cfg.max_attempts} lookups; "
              f"raise --max-attempts or lower --txid-space)")
    else:
        print("ATTACK FAILED  (the legitimate reply won the race)")
    return r