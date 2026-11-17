"""M2 OWNS THIS. The victim's DNS stub (models getaddrinfo + Windows behavior).

Contract:
  - resolve(qname) -> ip:
      1. if cache.get(qname) hits, return it
      2. else pick source_port (the one free port) + random txid
      3. send a query via the Fabric to the resolver
      4. accept the FIRST response whose txid matches -> cache.put() -> return ip
  - Windows profile: after 5 responses with the WRONG txid, give up this round
    (retransmit with a new txid). This 5-retry abort is WHY Windows is fast to
    poison, so model it carefully.

Because FakeFabric is synchronous, for Day-1 tests you can drive responses by
calling the fabric yourself. On RealFabric the timing makes the race real.
"""
import random
from ..fabric.message import DnsMessage
from ..fabric.fabric import BaseFabric
from .cache import DnsCache

CLIENT_IP = "203.0.113.77"


class ClientStub:
    def __init__(self, fabric: BaseFabric, cache: DnsCache, resolver_ip="203.0.113.53", 
                 source_port=49152, max_wrong=5):
        self.fabric = fabric                                                                    #fake network                       
        self.cache = cache                                                                      #DNS cache
        self.resolver_ip = resolver_ip                                                          #fake DNS server ip
        self.source_port = source_port                                                          #client port
        self.max_wrong = max_wrong                                                              #wrong response limit

        self.pending_txid = None                                                                #expected transacction id  
        self.pending_qname = None                                                               #domain being requested
        self.response = None                                                                    #received response
        self.wrong_count = 0                                                                    #of wrong txids
        self.fabric.bind(self.source_port, self._on_response)                                   #register the client's response handler

    def _on_response(self, msg):
        if self.pending_txid is None:                                                           #ignore message if no query is active
            return
        if not msg.is_response:                                                                 #only process DNS responses
            return
        if msg.src_ip != self.resolver_ip:                                                      #check the expected resolver
            return
        if msg.dst_ip != CLIENT_IP:                                                             #check that the response is for this client
            return
        if msg.src_port != 53 or msg.dst_port != self.source_port:
            return
        if msg.qname != self.pending_qname:                                                     #check the requested domain
            return
        if self.response is not None:                                                           #ignore responses if one was already accepted
            return
        if msg.txid != self.pending_txid:                                                       #check the transaction id
            self.wrong_count += 1
            return
        if msg.answer_ip is not None:                                                           #save response if it contains an ip
            self.response = msg

    def resolve(self, qname: str) -> str:
        cached_ip = self.cache.get(qname)                                                       #check if the domain is cached                    

        if cached_ip is not None:                                                               #return the cached ip if found
            return cached_ip

        self.pending_txid = random.randint(0, 65535)                                            #generate a random transaction id
        self.pending_qname = qname

        self.response = None                                                                    #reset previous response                         
        self.wrong_count = 0

        query = DnsMessage(                                                                     #create a DNS request            
            src_ip  = CLIENT_IP,
            dst_ip = self.resolver_ip,
            src_port = self.source_port,
            dst_port = 53,
            txid = self.pending_txid,
            qname = qname,
            is_response = False,
            answer_ip = None,
            ttl = 0
        )

        self.fabric.send(query)                                                                 #send request to the resolver
        reply = self.response                                                                   #get response from _on_response()

        self.pending_txid = None
        self.pending_qname = None                                                               #clear the current request
        self.response = None

        if reply is None:                                                                       #no response recieved
            raise TimeoutError("No DNS response received")

        self.cache.put(qname, reply.answer_ip, reply.ttl)                                       #store the answer in the cache

        return reply.answer_ip                                                                  #return the resolved ip address
