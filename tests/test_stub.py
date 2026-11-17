
from dns_demo.client.cache import DnsCache
from dns_demo.client.stub import ClientStub
from dns_demo.fabric.fabric import FakeFabric
from dns_demo.fabric.message import DnsMessage


def test_dns_lookup():
    # Create the fake network and cache
    fabric = FakeFabric()
    cache = DnsCache()

    # Create a fake DNS server
    def fake_resolver(query):
        response = DnsMessage(
            src_ip="203.0.113.53",
            dst_ip="203.0.113.77",
            src_port=53,
            dst_port=query.src_port,
            txid=query.txid,
            qname=query.qname,
            is_response=True,
            answer_ip="203.0.113.10",
            ttl=30
        )

        # Send the response to the client
        fabric.send(response)

    # Connect the fake server to port 53
    fabric.bind(53, fake_resolver)

    # Create the DNS client
    client = ClientStub(fabric, cache)

    # Resolve a domain
    ip = client.resolve("www.bank.example")

    # Check the result
    assert ip == "203.0.113.10"

    # Check that the IP was saved in the cache
    assert cache.get("www.bank.example") == "203.0.113.10"
