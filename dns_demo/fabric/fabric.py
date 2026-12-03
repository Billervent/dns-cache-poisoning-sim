"""The simulated network: an in-memory port table and message delivery.

FakeFabric delivers instantly (unit tests). RealFabric adds the timing that
makes the attack a race: the real reply pays a round trip, spoofed replies do not.
"""
import threading
import time
from typing import Callable, Dict, List, Set

from .message import DnsMessage

Handler = Callable[[DnsMessage], None]


class BaseFabric:
    def send(self, msg: DnsMessage) -> None: raise NotImplementedError
    def bind(self, port: int, handler: Handler) -> None: raise NotImplementedError
    def reserve_port(self, port: int) -> bool: raise NotImplementedError
    def free_port(self, port: int) -> None: raise NotImplementedError
    def observe(self, callback: Handler) -> None: raise NotImplementedError
    def free_ports(self) -> List[int]: raise NotImplementedError


class FakeFabric(BaseFabric):
    """Synchronous delivery in call order. Default port range is the Windows
    ephemeral range 49152-65535 (16,384 ports)."""

    def __init__(self, port_range=range(49152, 65536)):
        self._handlers: Dict[int, Handler] = {}
        self._observers: List[Handler] = []
        self._reserved: Set[int] = set()
        self._port_range = port_range

    def send(self, msg: DnsMessage) -> None:
        for obs in self._observers:      # the detector sees every packet
            obs(msg)
        h = self._handlers.get(msg.dst_port)
        if h:
            h(msg)

    def bind(self, port: int, handler: Handler) -> None:
        self._handlers[port] = handler

    def reserve_port(self, port: int) -> bool:
        if port in self._reserved:
            return False
        self._reserved.add(port)
        return True

    def free_port(self, port: int) -> None:
        self._reserved.discard(port)

    def observe(self, callback: Handler) -> None:
        self._observers.append(callback)

    def free_ports(self) -> List[int]:
        return [p for p in self._port_range if p not in self._reserved]


class RealFabric(BaseFabric):
    """Same API as FakeFabric, with timing so the TXID race is real.

    A spoofed reply is indistinguishable from the resolver's reply by content
    (both claim 203.0.113.53:53), so the fabric tells them apart by where they
    are produced instead:
      - the resolver's reply is sent while the fabric is delivering the
        client's query to it, so it has made a round trip and pays the RTT;
      - the off-path flood is injected from outside any delivery, so it
        arrives at once but is limited by the attacker's bandwidth.
    "Inside a delivery" is a per-thread depth counter, so DnsMessage needs no
    extra field.
    """

    def __init__(self, rtt_ms=20, attacker_pps=10000, port_range=range(49152, 65536)):
        self._handlers = {}
        self._observers = []
        self._reserved = set()
        self._port_range = port_range
        self.rtt = rtt_ms / 1000
        self.pps = attacker_pps
        self._tokens = attacker_pps
        self._last = time.monotonic()
        self._lock = threading.Lock()
        self._delivering = threading.local()

    def bind(self, port, handler): self._handlers[port] = handler
    def observe(self, cb): self._observers.append(cb)
    def reserve_port(self, port):
        if port in self._reserved: return False
        self._reserved.add(port); return True
    def free_port(self, port): self._reserved.discard(port)
    def free_ports(self): return [p for p in self._port_range if p not in self._reserved]

    def _depth(self):
        return getattr(self._delivering, "n", 0)

    def _deliver(self, msg):
        """Run the handler bound on msg.dst_port, marking this thread as inside
        a delivery so a reply sent from the handler counts as a round trip."""
        h = self._handlers.get(msg.dst_port)
        if not h:
            return
        self._delivering.n = self._depth() + 1
        try:
            h(msg)
        finally:
            self._delivering.n = self._depth() - 1

    def _deliver_after(self, delay, msg):
        # Zero-delay packets are delivered inline so a flood does not spawn
        # one timer thread per packet.
        if delay <= 0:
            self._deliver(msg)
        else:
            threading.Timer(delay, self._deliver, args=(msg,)).start()

    def _take_token(self):
        """Token bucket for the attacker's spoofed-reply bandwidth (packets/s)."""
        with self._lock:
            now = time.monotonic()
            self._tokens = min(self.pps, self._tokens + (now - self._last) * self.pps)
            self._last = now
            if self._tokens >= 1:
                self._tokens -= 1
                return True
            return False

    def send(self, msg):
        for obs in self._observers:
            obs(msg)

        # Real reply: produced during query delivery, so it pays the round trip.
        if msg.is_response and self._depth() > 0:
            self._deliver_after(self.rtt, msg)
            return

        # Spoofed reply: no round trip, but dropped once bandwidth runs out.
        if msg.is_response:
            if self._take_token():
                self._deliver_after(0, msg)
            return

        self._deliver_after(0, msg)
