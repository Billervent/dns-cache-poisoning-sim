import time
from dns_demo.fabric.message import DnsMessage
from dns_demo.fabric.fabric import RealFabric

def test_resolver_reply_is_delayed():
    fab = RealFabric(rtt_ms = 49)
    got = []
    fab.bind(49152, got.append)
    reply = DnsMessage("203.0.113.53","203.0.113.77",53,49152,1,"a.example", is_response=True, answer_ip="203.0.113.10", ttl=30)
    fab.send(reply)
    assert got == []
    time.sleep(0.1)
    assert len(got) == 1 # meaning tha the packed has arrived after the delay

    def test_attacker_is_rate_limited():
        fab = RealFabric(attacker_pps = 100)
        got = []
        fab.bind(49152, got.append)
        atk = DnsMessage("203.0.113.53", "203.0.113.77", 53, 49152, 7, "a.example", is_response=True, answer_ip="198.51.100.66", ttl=86400)

        for _ in range(100):
            fab.send(atk)


        time.sleep(0.5)
        assert len(got) < 1000
