"""The off-path attacker: floods spoofed replies that claim to come from the
resolver, brute-forcing the 16-bit TXID at the client's pinned source port.

Spoofing here is only a field value on an in-memory DnsMessage; nothing is sent
on a real network.
"""
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric

ATTACKER_IP = "198.51.100.66"      # where the victim gets redirected
RESOLVER_IP = "203.0.113.53"       # must match resolver/resolver.py
CLIENT_IP = "203.0.113.77"         # must match client/stub.py
POISON_TTL = 86400                 # long TTL so the poisoned entry outlives the demo

# The real TXID field is 16 bits. FAST_TXID_SPACE shrinks only the guessing
# space for a quick live run; the attack logic is unchanged.
FULL_TXID_SPACE = 65536
FAST_TXID_SPACE = 256


class OffPathAttacker:
    def __init__(self, fabric: BaseFabric, txid_space: int = FULL_TXID_SPACE):
        if not 1 <= txid_space <= FULL_TXID_SPACE:
            raise ValueError("txid_space must be between 1 and 65536")
        self.fabric = fabric
        self.txid_space = txid_space

    def flood(self, qname: str, client_port: int, count: int) -> None:
        """Send `count` spoofed replies, one per TXID guess, to client_port.

        Each reply forges the resolver as source and carries ATTACKER_IP as the
        answer. Whether one lands first is decided by the client and the fabric
        timing, not here.
        """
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
