"""The victim's DNS client (Windows stub resolver model).

It accepts the first reply whose TXID matches, and aborts a lookup after
max_wrong mismatched replies. That abort limit caps how many guesses the
off-path attacker can land per lookup.
"""
import random
import threading
from typing import Callable, Optional

from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric
from .cache import DnsCache

CLIENT_IP = "203.0.113.77"

# verifier(qname, candidate_ip) -> ip to cache and return, or None to reject.
Verifier = Callable[[str, str], Optional[str]]


class LookupRejected(Exception):
    """The verifier refused the answer the client received."""

    def __init__(self, qname: str, candidate_ip: str):
        super().__init__(f"answer {candidate_ip} for {qname} failed verification")
        self.qname = qname
        self.candidate_ip = candidate_ip


class ClientStub:
    def __init__(self, fabric: BaseFabric, cache: DnsCache, resolver_ip="203.0.113.53",
                 source_port=49152, max_wrong=5, max_rounds=5, txid_space=65536,
                 verifier: Optional[Verifier] = None):
        self.fabric = fabric
        self.cache = cache
        self.resolver_ip = resolver_ip
        self.source_port = source_port
        self.max_wrong = max_wrong          # wrong-TXID replies tolerated per lookup
        self.max_rounds = max_rounds        # queries per resolve() call
        self.txid_space = txid_space        # 65536 is the real 16-bit field; smaller only for a scaled demo
        self.verifier = verifier            # None: answers are trusted as received

        self.pending_txid = None
        self.pending_qname = None
        self.response = None
        self.wrong_count = 0
        self.last_uncached_reply = None
        self.response_event = threading.Event()
        self._lock = threading.Lock()       # replies arrive on fabric/timer threads

        self.fabric.bind(self.source_port, self._on_response)

    def _on_response(self, msg):
        with self._lock:
            if self.pending_txid is None:
                return
            if not msg.is_response:
                return
            # Address and port checks pass for spoofed replies too: the attacker
            # forges the resolver's IP and already knows the pinned source port.
            if msg.src_ip != self.resolver_ip:
                return
            if msg.dst_ip != CLIENT_IP:
                return
            if msg.src_port != 53 or msg.dst_port != self.source_port:
                return
            if msg.qname != self.pending_qname:
                return
            if self.response is not None:           # first valid reply wins
                return
            if self.wrong_count >= self.max_wrong:  # lookup already aborted
                return
            if msg.txid != self.pending_txid:
                self.wrong_count += 1
                if self.wrong_count >= self.max_wrong:
                    self.response_event.set()       # abort this lookup
                return
            if msg.answer_ip is not None and msg.ttl is not None:
                self.response = msg
                self.response_event.set()

    def _query_once(self, qname: str):
        """Send one query and wait for its outcome.

        Returns (reply or None, aborted_after_max_wrong).
        """
        with self._lock:
            # The TXID is the only secret left once the source port is pinned.
            txid = random.randint(0, self.txid_space - 1)
            self.pending_txid = txid
            self.pending_qname = qname
            self.response = None
            self.wrong_count = 0
            self.response_event.clear()

        query = DnsMessage(
            src_ip=CLIENT_IP,
            dst_ip=self.resolver_ip,
            src_port=self.source_port,
            dst_port=53,
            txid=txid,
            qname=qname,
            is_response=False,
            answer_ip=None,
            ttl=0,
        )
        self.fabric.send(query)
        self.response_event.wait(timeout=2)

        with self._lock:
            reply = self.response
            reached_limit = self.wrong_count >= self.max_wrong
            self.pending_txid = None
            self.pending_qname = None
            self.response = None
        return reply, reached_limit

    def resolve(self, qname: str) -> str:
        cached_ip = self.cache.get(qname)
        if cached_ip is not None:
            return cached_ip

        round_number = 0
        while round_number < self.max_rounds:
            round_number += 1
            reply, reached_limit = self._query_once(qname)

            if reply is None:
                if reached_limit:
                    continue
                raise TimeoutError("No DNS response received")

            ip, ttl = reply.answer_ip, reply.ttl
            if self.verifier is not None:
                verified = self.verifier(qname, reply.answer_ip)
                if verified is None:
                    raise LookupRejected(qname, reply.answer_ip)
                if verified != reply.answer_ip and self.last_uncached_reply is not None:
                    ttl = self.last_uncached_reply.ttl   # TTL of the verified answer
                ip = verified

            self.cache.put(qname, ip, ttl)
            return ip

        raise RuntimeError("Maximum DNS request rounds reached")

    def resolve_uncached(self, qname: str) -> Optional[str]:
        """One independent lookup that neither reads nor writes the cache.

        Used to verify a suspicious answer. Returns None if the lookup was
        aborted or timed out instead of raising.
        """
        reply, _ = self._query_once(qname)
        if reply is None:
            return None
        self.last_uncached_reply = reply
        return reply.answer_ip
