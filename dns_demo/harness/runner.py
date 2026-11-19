"""M5 OWNS THIS. Wires every module onto one Fabric and runs a scenario.

This is the INTEGRATION POINT (Day 2). Each import below is a teammate's
finished module. If the DnsMessage contract stayed frozen, this file is the
only place everything meets — and it should "just connect".

Keep this skeleton; fill the TODOs once modules are implemented.
"""
from .config import Config
from ..fabric.fabric import FakeFabric, RealFabric  # swap to RealFabric for timing
from ..resolver.resolver import MockResolver
from ..client.cache import DnsCache
from ..client.stub import ClientStub
from ..attacker.malware import MalwareAgent
from ..attacker.attacker import OffPathAttacker
from ..defense.detector import Detector
from ..defense.mitigator import Mitigator
from ..attacker.attacker import ATTACKER_IP


def run(cfg: Config) -> dict:
    fabric = RealFabric(rtt_ms =cfg.rtt_ms, attacker_pps=cfg.attacker_pps)
    MockResolver(fabric)
    cache = DnsCache()
    client = ClientStub(fabric, cache, source_port=cfg.source_port)

    detector = mitigator = None
    if cfg.defense_on:
        detector = Detector()
        detector.subscribe(fabric)
        mitigator = Mitigator(detector)
        # TODO (M4/M5): hand the mitigator to the client so it can withhold caching

    malware = MalwareAgent(fabric)
    attacker = OffPathAttacker(fabric)

    # TODO (M5): malware.reserve_ports(keep_free=cfg.source_port)
    #            attacker + malware race the resolver; measure time + trials
    # Decide the verdict:
    final_ip = cache.get(cfg.target)
    poisoned = (final_ip == ATTACKER_IP)
    print("CACHE POISONED" if poisoned else "ATTACK BLOCKED")
    return {"poisoned": poisoned, "final_ip": final_ip}
