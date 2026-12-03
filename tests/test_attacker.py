"""Tests for OffPathAttacker: a fake client port records what the flood sends."""
from dns_demo.fabric.fabric import FakeFabric
from dns_demo.attacker.attacker import (
    OffPathAttacker, ATTACKER_IP, RESOLVER_IP, FAST_TXID_SPACE,
)


def test_flood_sends_one_reply_per_txid():
    fab = FakeFabric()
    received = []
    fab.bind(49152, received.append)

    attacker = OffPathAttacker(fab)
    attacker.flood("www.bank.example", client_port=49152, count=10)

    assert len(received) == 10
    # each guess is a distinct TXID and every reply forges the resolver
    assert sorted(r.txid for r in received) == list(range(10))
    assert all(r.src_ip == RESOLVER_IP for r in received)
    assert all(r.answer_ip == ATTACKER_IP for r in received)
    assert all(r.is_response for r in received)


def test_flood_only_targets_the_given_port():
    fab = FakeFabric()
    client_port_msgs, other_port_msgs = [], []
    fab.bind(49152, client_port_msgs.append)
    fab.bind(49999, other_port_msgs.append)

    OffPathAttacker(fab).flood("www.bank.example", client_port=49152, count=5)

    assert len(client_port_msgs) == 5
    assert len(other_port_msgs) == 0


def test_txid_space_bounds_are_enforced():
    fab = FakeFabric()
    attacker = OffPathAttacker(fab, txid_space=16)
    try:
        attacker.flood("www.bank.example", client_port=49152, count=17)
        assert False, "expected a ValueError"
    except ValueError:
        pass


def test_fast_mode_shrinks_the_search_space():
    """The scaled demo space caps a full flood at 256 guesses."""
    fab = FakeFabric()
    received = []
    fab.bind(49152, received.append)

    attacker = OffPathAttacker(fab, txid_space=FAST_TXID_SPACE)
    attacker.flood("www.bank.example", client_port=49152, count=FAST_TXID_SPACE)

    assert len(received) == FAST_TXID_SPACE
    assert attacker.txid_space == 256
