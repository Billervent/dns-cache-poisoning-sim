"""M3 OWNS THIS (stretch goal). Models a home-router NAT sitting between the
Client Stub and the simulated WAN side where the off-path attacker lives.

WHY THIS FILE EXISTS
---------------------
Everywhere else in the repo assumes the client's traffic reaches the Fabric
with its own, unmodified source port -- that's the "no NAT" case, and it's
the project's MVP (Windows, no NAT; see README "Scope for 2 days"). This
file adds the NAT port-mapping behaviors from the project plan (section 3,
row "NAT port translation (cases 1-4)"; section 11, M3's "NAT cases 2-4:
derive the external port") so we can also demo the harder, more realistic
scenario where the client sits behind a home router. In that case, the
attacker can only land a spoofed reply if it can land it on the port the
ROUTER is using on the WAN side -- which is not always the client's real
source port.

This is a *model*, not a real NAT box: it's a pure in-memory lookup table
mapping (internal port, destination) -> external port, following the
mapping-behavior taxonomy from RFC 4787. Nothing here touches a real
network device, a real router, or sends a single real packet -- it stays
inside the same loopback-only, in-memory simulation as the rest of the
repo (see README "Legal & safety scope").

THE FOUR CASES (mapped to the project plan's "cases 1-4")
-----------------------------------------------------------
  Case 1 - No NAT (CASE_NONE)
      external_port == internal_port. This is the default everywhere else
      in the repo today -- i.e. not using this module at all is Case 1.

  Case 2 - Endpoint-Independent Mapping / EIM (CASE_EIM)
      The router hands out ONE external port per internal port and reuses
      it no matter which destination the client is talking to. Easiest for
      the attacker: observe/guess the port once, reuse it for every target.

  Case 3 - Address-Dependent Mapping / ADM (CASE_ADM)
      The external port depends on (internal port, destination IP). Same
      destination IP -> same port every time, but a different destination
      IP gets a different port. The attacker needs a prior observation of
      traffic to the SAME destination IP to derive the port.

  Case 4 - Address-and-Port-Dependent Mapping / "symmetric" NAT (CASE_APDM)
      The external port depends on the full (internal port, destination IP,
      destination port) flow. Hardest for the attacker: a prior observation
      almost never transfers to a new flow, because the mapped port changes
      whenever any part of the destination changes.

HOW THIS PLUGS INTO THE REST OF THE DEMO
-------------------------------------------
`MalwareAgent.signal()` (in attacker/malware.py) accepts an optional `nat`
argument. When one is supplied, the malware first asks
`can_attacker_derive_port()` whether the attack's prior observation lets it
predict the port for this new flow; if not, the attack simply can't proceed
via this technique under that NAT case, and `signal()` reports that instead
of quietly guessing wrong. When it can, `external_port_for()` gives the real
port to flood. Without a `nat` argument at all, everything behaves exactly
as before (the Case 1 / no-NAT MVP), so this file is purely additive and
never changes the frozen Fabric contract (fabric/message.py, fabric/fabric.py)
or anyone else's module.
"""
import itertools
from typing import Dict, Optional, Tuple

# The four NAT mapping behaviors, numbered to match the project plan's
# "NAT port translation (cases 1-4)" row.
CASE_NONE = 1   # no NAT at all (today's MVP / default everywhere else)
CASE_EIM = 2    # Endpoint-Independent Mapping
CASE_ADM = 3    # Address-Dependent Mapping
CASE_APDM = 4   # Address-and-Port-Dependent Mapping ("symmetric")

VALID_CASES = (CASE_NONE, CASE_EIM, CASE_ADM, CASE_APDM)


class Nat:
    """Simulates a router's outbound port-mapping table.

    Call `external_port_for(...)` every time the (simulated) client sends a
    packet out through the router, to find out what port it actually shows
    up with on the WAN side -- which is the port the off-path attacker has
    to hit, not the client's real source port.
    """

    def __init__(self, case: int = CASE_NONE, start_port: int = 50000):
        if case not in VALID_CASES:
            raise ValueError(f"case must be one of {VALID_CASES}, got {case}")
        self.case = case
        # Monotonically increasing port allocator -- stands in for "the
        # router picks the next free WAN-side port it has available".
        self._next_port = itertools.count(start_port)
        # The allocation table itself. Its *key shape* is what actually
        # encodes the difference between the three NAT'd cases below.
        self._table: Dict[Tuple, int] = {}

    def _key_for(self, internal_port: int, dest_ip: str, dest_port: int) -> Tuple:
        """The lookup key defines each case's mapping granularity -- this is
        the one piece of logic that makes the three NAT'd cases different."""
        if self.case == CASE_EIM:
            return (internal_port,)                       # reused for ANY destination
        if self.case == CASE_ADM:
            return (internal_port, dest_ip)                # reused only for the same dest IP
        # CASE_APDM: a fresh mapping per exact (internal_port, ip, port) flow
        return (internal_port, dest_ip, dest_port)

    def external_port_for(self, internal_port: int, dest_ip: str, dest_port: int) -> int:
        """Return the external (WAN-side) port this outgoing packet gets mapped to."""
        if self.case == CASE_NONE:
            return internal_port   # pass-through: no router in the way

        key = self._key_for(internal_port, dest_ip, dest_port)
        if key not in self._table:
            self._table[key] = next(self._next_port)
        return self._table[key]

    def can_attacker_derive_port(
        self,
        observed_internal_port: int,
        target_dest_ip: str,
        target_dest_port: int,
        observed_dest_ip: Optional[str] = None,
        observed_dest_port: Optional[int] = None,
    ) -> bool:
        """
        Models whether an off-path attacker who previously observed ONE
        mapping (e.g. an earlier, ordinary lookup the client made to some
        destination) can predict the external port for a NEW query headed
        to (target_dest_ip, target_dest_port).

        This is exactly the "NAT port-derivation" step the project plan
        asks M3 to build for cases 2-4 (section 11):
          - Case 1 (no NAT): trivially yes -- there's no mapping to derive.
          - Case 2 (EIM):    yes -- the same port is reused everywhere.
          - Case 3 (ADM):    yes only if the attacker's earlier observation
                             was for the SAME destination IP.
          - Case 4 (APDM):   yes only if the earlier observation was for the
                             exact same (destination IP, destination port)
                             pair -- in practice this almost never holds for
                             a fresh target, which is why symmetric NAT is
                             the strongest defense of the four.
        """
        if self.case in (CASE_NONE, CASE_EIM):
            return True
        if self.case == CASE_ADM:
            return observed_dest_ip == target_dest_ip
        # CASE_APDM
        return (observed_dest_ip == target_dest_ip
                and observed_dest_port == target_dest_port)
