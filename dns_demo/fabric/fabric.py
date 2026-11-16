"""The Fabric is the fake network. It is the SEAM between all modules.

Two classes:
  - FakeFabric  -> DONE. Synchronous, in-memory. Everyone tests against this
                   on Day 1 so modules work in isolation before integration.
  - RealFabric  -> M1's Day-1/2 job. Same methods, but adds RTT delay and a
                   bandwidth limit (token bucket) so the TXID race is real.

THE FABRIC API (the four things every module is allowed to use):
  send(msg)              -> put a DnsMessage on the wire
  bind(port, handler)    -> "I want to receive messages sent to this port"
                            (this replaces the earlier recv() sketch)
  reserve_port(port) / free_port(port)   -> the port-reservation primitive
  observe(callback)      -> the Detector sniffs ALL traffic here
"""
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
    """TODO (M1): same API as FakeFabric, but:
      - send() applies an RTT delay to the resolver's reply
      - send() is rate-limited by attacker_pps (token bucket)
      - runs on a background thread / event loop so the race is real
    Start by copying FakeFabric, then add timing. Keep the method signatures
    identical so nobody else has to change a line.
    """
    def __init__(self, rtt_ms: int, attacker_pps: int):
        raise NotImplementedError("M1 builds this on top of FakeFabric")
