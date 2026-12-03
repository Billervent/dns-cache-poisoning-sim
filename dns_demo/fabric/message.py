"""The DNS packet model every module exchanges through the Fabric.

This is the shared contract: modules never import each other, they only build
and read DnsMessage objects. Renaming a field breaks every module.
"""
from dataclasses import dataclass
from typing import Optional


@dataclass
class DnsMessage:
    src_ip: str            # RFC 5737 documentation IPs only
    dst_ip: str
    src_port: int
    dst_port: int          # 53 for a query going to the resolver
    txid: int              # 16-bit transaction ID, 0..65535
    qname: str             # e.g. "www.bank.example"
    is_response: bool = False
    answer_ip: Optional[str] = None   # responses only
    ttl: Optional[int] = None         # responses only, in seconds

    def reply(self, answer_ip: str, ttl: int) -> "DnsMessage":
        """Build the response to this query (source and destination swapped)."""
        return DnsMessage(
            src_ip=self.dst_ip, dst_ip=self.src_ip,
            src_port=self.dst_port, dst_port=self.src_port,
            txid=self.txid, qname=self.qname,
            is_response=True, answer_ip=answer_ip, ttl=ttl,
        )
