"""M3's tests for the NAT stretch goal: the four port-mapping cases from the
project plan (section 3's "NAT port translation (cases 1-4)" row).
"""
import pytest

from dns_demo.nat.nat import Nat, CASE_NONE, CASE_EIM, CASE_ADM, CASE_APDM

RESOLVER_IP = "203.0.113.53"
OTHER_IP = "203.0.113.99"


def test_case_none_is_pure_pass_through():
    nat = Nat(case=CASE_NONE)
    assert nat.external_port_for(49152, RESOLVER_IP, 53) == 49152
    assert nat.external_port_for(49152, OTHER_IP, 53) == 49152


def test_case_eim_reuses_one_port_for_every_destination():
    nat = Nat(case=CASE_EIM)
    p1 = nat.external_port_for(49152, RESOLVER_IP, 53)
    p2 = nat.external_port_for(49152, OTHER_IP, 5353)
    assert p1 == p2   # same internal port -> same external port, any destination


def test_case_adm_varies_by_destination_ip():
    nat = Nat(case=CASE_ADM)
    p_resolver = nat.external_port_for(49152, RESOLVER_IP, 53)
    p_other = nat.external_port_for(49152, OTHER_IP, 53)
    p_resolver_again = nat.external_port_for(49152, RESOLVER_IP, 53)
    assert p_resolver != p_other           # different dest IP -> different port
    assert p_resolver == p_resolver_again  # same dest IP -> same port, every time


def test_case_apdm_varies_by_destination_port_too():
    nat = Nat(case=CASE_APDM)
    p_53 = nat.external_port_for(49152, RESOLVER_IP, 53)
    p_5353 = nat.external_port_for(49152, RESOLVER_IP, 5353)
    assert p_53 != p_5353   # same IP, different dest port -> different mapping


@pytest.mark.parametrize("case", [CASE_NONE, CASE_EIM])
def test_easy_cases_are_always_derivable(case):
    nat = Nat(case=case)
    assert nat.can_attacker_derive_port(
        observed_internal_port=49152,
        target_dest_ip=RESOLVER_IP, target_dest_port=53,
        observed_dest_ip=OTHER_IP, observed_dest_port=5353,
    ) is True


def test_adm_is_derivable_only_for_the_same_destination_ip():
    nat = Nat(case=CASE_ADM)
    assert nat.can_attacker_derive_port(
        observed_internal_port=49152,
        target_dest_ip=RESOLVER_IP, target_dest_port=53,
        observed_dest_ip=RESOLVER_IP, observed_dest_port=5353,  # same IP, diff port: OK
    ) is True
    assert nat.can_attacker_derive_port(
        observed_internal_port=49152,
        target_dest_ip=RESOLVER_IP, target_dest_port=53,
        observed_dest_ip=OTHER_IP, observed_dest_port=53,       # diff IP: not derivable
    ) is False


def test_apdm_requires_an_exact_match_on_ip_and_port():
    nat = Nat(case=CASE_APDM)
    assert nat.can_attacker_derive_port(
        observed_internal_port=49152,
        target_dest_ip=RESOLVER_IP, target_dest_port=53,
        observed_dest_ip=RESOLVER_IP, observed_dest_port=53,    # exact match: OK
    ) is True
    assert nat.can_attacker_derive_port(
        observed_internal_port=49152,
        target_dest_ip=RESOLVER_IP, target_dest_port=53,
        observed_dest_ip=RESOLVER_IP, observed_dest_port=5353,  # same IP, diff port: fails
    ) is False


def test_rejects_an_invalid_case_number():
    with pytest.raises(ValueError):
        Nat(case=99)
