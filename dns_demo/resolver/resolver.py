"""The legitimate recursive resolver the victim queries.

It answers www.bank.example with the real IP; under RealFabric that answer
arrives one RTT later, which is the window the spoofed replies race into.
"""
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric

RESOLVER_IP = "203.0.113.53"
RESOLVER_PORT = 53
LEGIT_IP = "203.0.113.10"      # the real answer for www.bank.example
DEFAULT_TTL = 30


class MockResolver:
    def __init__(self, fabric: BaseFabric, zone=None):
        self.fabric = fabric
        self.zone = zone or {"www.bank.example": LEGIT_IP}
        fabric.bind(RESOLVER_PORT, self._on_query)

    def _on_query(self, msg: DnsMessage) -> None:
        if msg.is_response:
            return
        answer = self.zone.get(msg.qname)
        if answer is None:
            return
        self.fabric.send(msg.reply(answer_ip=answer, ttl=DEFAULT_TTL))
