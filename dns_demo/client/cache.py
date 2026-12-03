"""The victim's OS-wide DNS cache (a model, not the real Windows cache).

Poisoning succeeds when a forged answer is stored here, because every later
lookup for the name is served from the cache.
"""
import time
from typing import Callable, Optional


class DnsCache:
    def __init__(self, time_fn: Callable[[], float] = time.monotonic):
        self._now = time_fn                 # injectable clock for tests
        self._store = {}                    # qname -> (ip, expires_at)

    def put(self, qname: str, ip: str, ttl: int) -> None:
        if ttl <= 0:
            self._store.pop(qname, None)
            return
        self._store[qname] = (ip, self._now() + ttl)

    def get(self, qname: str) -> Optional[str]:
        if qname not in self._store:
            return None
        ip, expires_at = self._store[qname]
        if self._now() >= expires_at:
            del self._store[qname]
            return None
        return ip

    def flush(self) -> None:
        self._store.clear()
