"""M2 OWNS THIS. The OS-wide DNS cache MODEL (not the real Windows cache).

Contract (write code so these are true):
  - put(qname, ip, ttl): store an answer with its time-to-live
  - get(qname) -> ip or None: return ip only if present AND not expired
  - flush(): empty the cache  (Windows lets any user do this -> fast retries)
Use an injected clock (time_fn) so tests can fast-forward TTL without sleeping.
"""
from typing import Optional, Callable
import time


class DnsCache:
    def __init__(self, time_fn: Callable[[], float] = time.monotonic):
        self._now = time_fn
        self._store = {}   # qname -> (ip, expires_at)

    def put(self, qname: str, ip: str, ttl: int) -> None:
        raise NotImplementedError("M2: store ip with expiry = now + ttl")

    def get(self, qname: str) -> Optional[str]:
        raise NotImplementedError("M2: return ip if present and not expired")

    def flush(self) -> None:
        raise NotImplementedError("M2: empty the store")
