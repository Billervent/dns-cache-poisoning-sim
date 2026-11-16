"""M3 OWNS THIS. The off-path attacker (spoofs the resolver's IP in-sim).

Contract:
  - flood(qname, client_port, count): send `count` spoofed responses, each a
    DnsMessage with src_ip = resolver, dst_port = client_port, answer_ip =
    attacker IP, and a DIFFERENT txid each time (brute-forcing the 16-bit TXID).
There is no real spoofing — src_ip is just a field we set.
"""
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric

ATTACKER_IP = "198.51.100.66"      # where we want the victim redirected
RESOLVER_IP = "203.0.113.53"
CLIENT_IP = "203.0.113.77"
POISON_TTL = 86400                 # large TTL so the poison sticks


class OffPathAttacker:
    def __init__(self, fabric: BaseFabric):
        self.fabric = fabric

    def flood(self, qname: str, client_port: int, count: int) -> None:
        raise NotImplementedError(
            "M3: send `count` spoofed responses, each with a different txid")
