"""M2 OWNS THIS. The victim's DNS stub (models getaddrinfo + Windows behavior).

Contract:
  - resolve(qname) -> ip:
      1. if cache.get(qname) hits, return it
      2. else pick source_port (the one free port) + random txid
      3. send a query via the Fabric to the resolver
      4. accept the FIRST response whose txid matches -> cache.put() -> return ip
  - Windows profile: after 5 responses with the WRONG txid, give up this round
    (retransmit with a new txid). This 5-retry abort is WHY Windows is fast to
    poison, so model it carefully.

Because FakeFabric is synchronous, for Day-1 tests you can drive responses by
calling the fabric yourself. On RealFabric the timing makes the race real.
"""
import random
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric
from .cache import DnsCache

CLIENT_IP = "203.0.113.77"


class ClientStub:
    def __init__(self, fabric: BaseFabric, cache: DnsCache,
                 resolver_ip="203.0.113.53", source_port=49152,
                 max_wrong=5):
        self.fabric = fabric
        self.cache = cache
        self.resolver_ip = resolver_ip
        self.source_port = source_port
        self.max_wrong = max_wrong      # Windows = 5
        # TODO (M2): bind(source_port, self._on_response) and track pending txid
        raise NotImplementedError("M2: wire up resolve() + the 5-retry window")

    def resolve(self, qname: str) -> str:
        raise NotImplementedError("M2")
