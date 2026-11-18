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
    def __init__(self, fabric: BaseFabric, txid_space: int = 65536):
        if not 1 <= txid_space <= 65536:
            raise ValueError("txid_space must be between 1 and 65536")
        self.fabric = fabric
        self.txid_space = txid_space  # use 16 or 256 for a quick demo

    def flood(self, qname: str, client_port: int, count: int) -> None:
        """Send distinct guesses in the simulated transaction-ID space."""
        if not 0 <= count <= self.txid_space:
            raise ValueError("count cannot exceed the unique TXID space")
        for txid in range(count):
            reply = DnsMessage(
                src_ip=RESOLVER_IP, dst_ip=CLIENT_IP,
                src_port=53, dst_port=client_port,
                txid=txid, qname=qname, is_response=True,
                answer_ip=ATTACKER_IP, ttl=POISON_TTL,
            )
            self.fabric.send(reply)

