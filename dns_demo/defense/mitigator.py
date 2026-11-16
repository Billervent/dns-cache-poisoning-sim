"""M4 OWNS THIS. The Mitigator reacts once the Detector trips.

Contract (the paper's defenses — start with the LAST one, it's the safest):
  - dont_cache_until_verified(response): under attack, do not cache the answer
    until it's confirmed. This alone stops poisoning -> build this first.
  - verify_by_repeat(client, qname): accept only if two lookups agree.
  - verify_by_ptr(ip, qname): reverse-lookup check (opportunistic).
  - kill_and_retry(malware): stop the port-reserving process, free ports, resend.
For the 2-day demo, dont_cache_until_verified is the must-have; the rest are
stretch.
"""


class Mitigator:
    def __init__(self, detector):
        self.detector = detector

    def dont_cache_until_verified(self, response) -> bool:
        """Return True if it's safe to cache, False to withhold (under attack)."""
        raise NotImplementedError(
            "M4: if detector.attack_detected(), withhold caching")
