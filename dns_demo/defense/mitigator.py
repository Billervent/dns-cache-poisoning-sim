"""Client-side mitigation, active once the Detector has tripped.

Answers received under attack are verified with independent repeat lookups
before use, and nothing is cached until verified. A forged reply then has to
win the TXID race again on every verification lookup.
"""


class Mitigator:
    def __init__(self, detector, verify_lookups: int = 2):
        self.detector = detector
        self.verify_lookups = verify_lookups
        self.withheld = 0         # cache writes refused
        self.rejected = 0         # answers that failed verification
        self._verified = set()    # (qname, ip) pairs confirmed by verify_answer()
        self.last_answers = []    # results of the most recent repeat lookups

    def verify_answer(self, client, qname: str, candidate_ip: str):
        """Return the IP to trust for qname, or None to reject the answer.

        Not under attack: the candidate is trusted as is. Under attack: repeat
        the lookup verify_lookups times without the cache and trust the result
        only if every repeat returns the same IP. That agreed IP is returned,
        which may be the real answer when the candidate was forged.
        """
        if not self.detector.attack_detected():
            return candidate_ip
        answers = [client.resolve_uncached(qname) for _ in range(self.verify_lookups)]
        self.last_answers = answers
        first = answers[0]
        if first is not None and all(a == first for a in answers):
            self._verified.add((qname, first))
            return first
        self.rejected += 1
        return None

    def verify_by_repeat(self, client, qname) -> bool:
        """True if two independent uncached lookups agree."""
        a = client.resolve_uncached(qname)
        b = client.resolve_uncached(qname)
        return a is not None and a == b

    def dont_cache_until_verified(self, response) -> bool:
        """Cache gate: under attack, allow only answers verify_answer() confirmed."""
        if not self.detector.attack_detected():
            return True
        if (response.qname, response.answer_ip) in self._verified:
            return True
        self.withheld += 1
        print(f"[MITIGATOR] withholding {response.qname} -> "
              f"{response.answer_ip} (unverified, under attack)")
        return False
