"""Client-side attack detector: watches all Fabric traffic for the attack's
two signatures, a burst of wrong-TXID replies and mass port reservation.
"""
import threading
import time
from collections import deque

from ..fabric.fabric import BaseFabric


class Detector:
    def __init__(self, wrong_txid_threshold: int = 10,
                 window_s: float = 5.0,
                 port_reserved_ratio: float = 0.9,
                 total_ports: int = None):
        self.wrong_txid_threshold = wrong_txid_threshold
        self.window_s = window_s                    # sliding window for wrong replies
        self.port_reserved_ratio = port_reserved_ratio
        # None: measured from the fabric in subscribe(), so it matches the port range.
        self.total_ports = total_ports

        self._fabric = None
        self._lock = threading.Lock()
        self._pending = {}             # (client ip, port) -> (txid, qname) awaited
        self._wrong_times = deque()    # timestamps of wrong replies, oldest first
        self._wrong_count = 0
        self._tripped = False
        self.reason = None

    def subscribe(self, fabric: BaseFabric) -> None:
        # Must run before the malware reserves ports, or the baseline is wrong.
        self._fabric = fabric
        if self.total_ports is None:
            self.total_ports = len(fabric.free_ports())
        fabric.observe(self._on_traffic)

    def _on_traffic(self, msg) -> None:
        with self._lock:
            if not msg.is_response:
                self._pending[(msg.src_ip, msg.src_port)] = (msg.txid, msg.qname)
                self._check_port_reservation()
                return

            key = (msg.dst_ip, msg.dst_port)
            pending = self._pending.get(key)
            if pending is None:
                return
            txid, qname = pending

            if msg.txid == txid and msg.qname == qname:
                del self._pending[key]      # valid reply, real or a lucky guess
                return

            # A wrong TXID aimed at a client that is waiting: one brute-force guess.
            now = time.monotonic()
            self._wrong_times.append(now)
            while now - self._wrong_times[0] > self.window_s:
                self._wrong_times.popleft()
            self._wrong_count = len(self._wrong_times)
            if self._wrong_count >= self.wrong_txid_threshold:
                self._trip(f"wrong-TXID flood: {self._wrong_count} bad "
                           f"replies in {self.window_s}s for {qname}")

    def _check_port_reservation(self) -> None:
        # Normal software never holds ~all ephemeral ports; the malware must.
        if self._tripped or self._fabric is None:
            return
        if not self.total_ports:
            return
        n = self.total_ports - len(self._fabric.free_ports())
        if n >= self.port_reserved_ratio * self.total_ports:
            self._trip(f"port-reservation signature: {n}/{self.total_ports} "
                       f"ports reserved")

    def _trip(self, reason: str) -> None:
        if not self._tripped:
            self._tripped = True
            self.reason = reason
            print(f"[DETECTOR] ATTACK DETECTED - {reason}")

    def attack_detected(self) -> bool:
        return self._tripped

    def reset(self) -> None:
        with self._lock:
            self._pending.clear()
            self._wrong_times.clear()
            self._wrong_count = 0
            self._tripped = False
            self.reason = None
