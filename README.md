# DNS Cache Poisoning — Local Simulation & Defense Demo

Academic demo (5 members, 2-day build) based on Alharbi et al., *Collaborative
Client-Side DNS Cache Poisoning Attack* (IEEE 2018). We reproduce the attack in
a **fully local simulation** and show the paper's client-side defense stopping it.

## Legal & safety scope — read first
- **Loopback / in-memory only.** No real network, no real spoofing. "Spoofed"
  source IPs are just fields on a `DnsMessage` object.
- **Our own cache model**, not the real Windows DNS cache. We never touch
  `dnsapi.dll` or the OS resolver.
- **Documentation IPs** (RFC 5737: 203.0.113.x, 198.51.100.x) and `.example`
  names (RFC 2606) only. No real bank, no real resolver.
- No DoS against anything real. Do not point this at real infrastructure.
- Scope for 2 days: **Windows profile, no NAT.** NAT and Mac/Linux are cut.

## How to work separately (the whole point)
1. **Freeze the contract first.** `dns_demo/fabric/message.py` (`DnsMessage`)
   and the four Fabric methods in `fabric.py` are frozen Day 1, hour 1. Nobody
   changes a field name without telling the group.
2. **Build against `FakeFabric`, not each other.** It's done and tested. Every
   module takes a Fabric in `__init__`, binds to a port, and only passes
   `DnsMessage` objects. No module imports another teammate's module.
3. **Copy the worked example.** `resolver/resolver.py` + `tests/test_resolver.py`
   show the exact pattern. Make your own module + test pass against FakeFabric.
4. **Day 2 = plug in.** `harness/runner.py` is the only place everything meets.
   If the contract held, it just connects.

## Who owns what
| Folder | Owner | Status |
| --- | --- | --- |
| `fabric/` + `resolver/` | M1 (Maria) | core DONE; `RealFabric` (timing) = M1's task |
| `client/` (cache, stub) | M2 (Natalie) | stubs — implement + un-skip `test_cache_TEMPLATE.py` |
| `attacker/` (malware, attacker) | M3 (Anika) | stubs |
| `defense/` (detector, mitigator) | M4 (Izzi) | stubs |
| `harness/` (config, runner, charts) | M5 (Allen) | config DONE; runner skeleton |
dns_demo/
  fabric/        # M1: Fabric, port table, DnsMessage
    message.py       # the DnsMessage dataclass (frozen day 1)
    fabric.py        # send/recv, RTT delay, bandwidth
  resolver/      # M1: mock resolver + DoS counter
    resolver.py
  client/        # M2: victim
    cache.py         # DnsCache (TTL)
    stub.py          # resolve(): port+TXID, Windows 5-retry
  attacker/      # M3
    malware.py       # reserve ports, trigger, signal
    attacker.py      # spoofed replies, TXID brute force
  defense/       # M4
    detector.py      # wrong-TXID + port-reservation signatures
    mitigator.py     # kill / verify / don't-cache
  harness/       # M5
    config.py        # the scenario knobs
    runner.py        # runs a scenario, logs result
    charts.py        # matplotlib plots
  tests/         # one test file per module
run.py           # one command: python run.py --attack --defense
README.md        # scope + legal note + how to run
## Run
```
pip install pytest matplotlib
pytest -q            # test_fabric + test_resolver pass today
python run.py        # full attack once modules are done -> CACHE POISONED
python run.py --defense                               -> ATTACK BLOCKED
```
