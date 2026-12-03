"""Scenario parameters for one attack run."""
from dataclasses import dataclass, replace

FULL_TXID_SPACE = 65536


@dataclass
class Config:
    os_profile: str = "windows"   # only the Windows profile is modelled
    rtt_ms: int = 20              # client <-> resolver round trip
    attacker_pps: int = 10000     # spoofed packets per second
    ttl_s: int = 30
    defense_on: bool = False
    target: str = "www.bank.example"
    source_port: int = 49152      # the one port the malware leaves free
    # TXID guessing space. The real field is 16-bit (65536); the demo scales it
    # down so a run lands in a few hundred guesses. Client and attacker both use it.
    txid_space: int = 256
    # Backstop on victim lookups. The client aborts after 5 wrong replies, so
    # the attacker lands ~5 guesses per lookup: about txid_space/5 lookups on average.
    max_attempts: int = 5000


def full_txid(cfg: Config) -> Config:
    """The same scenario over the real 16-bit TXID space.

    About 13,100 lookups are needed on average; 100,000 leaves roughly a
    1-in-2,000 chance that no guess lands.
    """
    return replace(cfg, txid_space=FULL_TXID_SPACE, max_attempts=100000)
