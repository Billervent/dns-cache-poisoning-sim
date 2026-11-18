import threading, time
from .message import DnsMessage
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
    """Good enough to unit-test every module. No threads, no delay."""

    def __init__(self, port_range=range(49152, 65536)):
        self._handlers: Dict[int, Handler] = {}
        self._observers: List[Handler] = []
        self._reserved: Set[int] = set()
        self._port_range = port_range

    def send(self, msg: DnsMessage) -> None:
        for obs in self._observers:      # detector sees everything
            obs(msg)
        h = self._handlers.get(msg.dst_port)
        if h:
            h(msg)                        # deliver immediately (order = call order)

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
    def __init__(self, rtt_ms=49, attacker_pps=10000):
        self._handlers = {} # port (who receives there)
        self._observers = [] # detector callbacks
        self._reserved = set() # reserved ports
        self.rtt = rtt_ms / 1000 # ms -> seconds
        self.pps = attacker_pps
        self._tokens = attacker_pps
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def bind(self, port, handler): self._handlers[port] = handler
    def observe(self, cb): self._observers.append(cb)
    def reserve_port(self, port):
        if port in self._reserved: return False
        self._reserved.add(port); return True
    def free_port(self, port): self._reserved.discard(port)

    # 49152-65536 corresponds to the range for the ephemeral port reservation range (on Windows)
    def free_ports(self): return [p for p in range(49152, 65536) if p not in self._reserved]

    # delayed for authentic reply
    #instant delivery for the attacker packet
    def _deliver_after(self, delay, msg):

        def go():
            # h is the handler listening on the destination port of the message
            h = self._handlers.get(msg.dst_port)
            if h: h(msg)

        # lets the delayed real reply and instant attacker flood happen at the same time
        # time.sleep() would cause everything to freeze -- no race
        threading.Timer(delay, go).start()

    def _take_token(self):
        with self._lock:
            now = time.monotonic()
            self._tokens = min(self.pps, self._tokens + (now - self._last) * self.pps)
            self._last = now
            if self._tokens >= 1:
                self._tokens -= 1
                return True
            return False

    def _send(self, msg):
        for obs in self._observers: obs(msg)
        if msg.is_resoibse and msg.src_port == 53:
            self._deliver_after(self.rtt, msg)
        else:
            if self._take_token():
                self._deliver_after(0, msg)
