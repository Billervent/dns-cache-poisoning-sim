"""Tests for Mitigator.verify_answer() and the cache gate, with stand-in objects."""
from types import SimpleNamespace

from dns_demo.defense.mitigator import Mitigator


class _Detector:
    def __init__(self, tripped):
        self.tripped = tripped

    def attack_detected(self):
        return self.tripped


class _Client:
    """Returns the queued answers from resolve_uncached(), in order."""
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = 0

    def resolve_uncached(self, qname):
        self.calls += 1
        return self.answers.pop(0)


def test_no_attack_trusts_candidate_without_extra_lookups():
    m = Mitigator(_Detector(False))
    client = _Client([])
    assert m.verify_answer(client, "www.bank.example", "198.51.100.66") == "198.51.100.66"
    assert client.calls == 0


def test_under_attack_agreeing_repeats_are_trusted_and_cacheable():
    m = Mitigator(_Detector(True))
    ip = m.verify_answer(_Client(["203.0.113.10", "203.0.113.10"]), "www.bank.example", "198.51.100.66")
    assert ip == "203.0.113.10"
    ok = m.dont_cache_until_verified(SimpleNamespace(qname="www.bank.example", answer_ip=ip))
    assert ok


def test_under_attack_disagreeing_or_missing_repeats_reject():
    m = Mitigator(_Detector(True))
    assert m.verify_answer(_Client(["203.0.113.10", None]), "www.bank.example", "198.51.100.66") is None
    assert m.verify_answer(_Client([None, None]), "www.bank.example", "198.51.100.66") is None
    assert m.rejected == 2


def test_unverified_answer_is_withheld_under_attack():
    m = Mitigator(_Detector(True))
    ok = m.dont_cache_until_verified(SimpleNamespace(qname="www.bank.example", answer_ip="198.51.100.66"))
    assert not ok and m.withheld == 1


def test_verify_by_repeat_no_longer_calls_a_missing_method():
    m = Mitigator(_Detector(True))
    assert m.verify_by_repeat(_Client(["203.0.113.10", "203.0.113.10"]), "www.bank.example")
