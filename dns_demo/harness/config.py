"""M5 OWNS THIS. The scenario knobs the runner sweeps."""
from dataclasses import dataclass


@dataclass
class Config:
    os_profile: str = "windows"   # windows (unix = out of scope for 2 days)
    rtt_ms: int = 20
    attacker_pps: int = 10000     # spoofed packets per second
    ttl_s: int = 30
    defense_on: bool = False
    target: str = "www.bank.example"
    source_port: int = 49152
