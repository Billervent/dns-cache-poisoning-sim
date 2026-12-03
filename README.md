# DNS Cache Poisoning — Local Simulation & Defense Demo

Academic demo (5 members, 2-day build) based on Alharbi et al., *Collaborative
Client-Side DNS Cache Poisoning Attack* (IEEE INFOCOM 2019). We reproduce the
attack in a **fully local simulation** and show a client-side defense stopping it.

The defense is our own design, not the paper's: a detector flags the
port-reservation signature (one program holding almost every ephemeral port) or
a burst of wrong-TXID replies, and a mitigator then verifies answers with
independent repeat lookups and caches nothing unverified.

**Live demo:** https://dns-cache-poisoning-sim.onrender.com/ (hosted on Render's
free tier: the first visit after a quiet spell can take about a minute while
the server wakes up, and only one run happens at a time, so a run started by
someone else may make yours wait). The simulation runs on the server, in
memory, exactly as it does locally.

## Legal & safety scope — read first
- **Loopback / in-memory only.** No real network, no real spoofing. "Spoofed"
  source IPs are just fields on a `DnsMessage` object.
- **Our own cache model**, not the real Windows DNS cache. We never touch
  `dnsapi.dll` or the OS resolver.
- **Documentation IPs** (RFC 5737: 203.0.113.x, 198.51.100.x) and `.example`
  names (RFC 2606) only. No real bank, no real resolver.
- No DoS against anything real. Do not point this at real infrastructure.
- Scope for 2 days: **Windows profile, no NAT.** NAT and Mac/Linux are out of scope.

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
| `fabric/` + `resolver/` | M1 (Maria) | done — `FakeFabric`, `RealFabric` (timing), resolver |
| `client/` (cache, stub) | M2 (Natalie) | done — cache + stub with 5-retry window |
| `attacker/` (malware, attacker) | M3 (Anika) | done — off-path flood, port reservation |
| `defense/` (detector, mitigator) | M4 (Izzi) | done — flood + port-reservation signatures, verify-before-cache |
| `harness/` (config, runner, charts) | M5 (Allen) | done — full attack/defense runner |
| `viz/` (visualizer) | Isabelle | done — browser replay of a recorded run |

On this branch all modules are merged and wired together. See
[`INTEGRATION.md`](INTEGRATION.md) for what was merged and the changes that were
needed to make the pieces run together.

## Run
Quickest way to see the browser demo: double-click `start_demo.bat` (Windows)
or run `sh start_demo.sh` (macOS/Linux). It starts the server and opens
http://localhost:8000. Needs Python 3.8+; nothing to install.

```
pip install pytest matplotlib    # matplotlib only for the chart
pytest -q                        # 55 tests pass
python run.py                    # attack, no defense  -> CACHE POISONED
python run.py --defense          # defense on          -> ATTACK BLOCKED
python run.py --full             # real 16-bit TXID space (65,536 values)
python -m viz.server             # browser demo at http://localhost:8000
```
Useful flags: `--rtt`, `--pps`, `--txid-space` (default 256, a scaled-down
space so a run lands in about 50 lookups), `--max-attempts`. `--full` uses
65,536 values and needs about 13,000 lookups on average; it takes a few
seconds. All times printed are simulated, not real-world network times.

What a run does: the malware holds every ephemeral port but one, so the
client's source port is known; for each victim lookup the attacker sends 5
spoofed replies (the client aborts after 5 wrong ones); the malware keeps
triggering lookups until a TXID guess matches. After the attack the victim
looks the name up again, which shows what the cache holds. With the defense on,
the forged answer fails verification and the real answer is cached instead.

Charts (optional, needs `matplotlib`): `python -m dns_demo.harness.charts`
sweeps the TXID space and plots the brute-force cost (victim lookups to poison)
to `poison_cost.png`. The printed table works even without matplotlib.

The browser demo is described in [`viz/README.md`](viz/README.md). The current
page follows `viz/design/e4_feed.png`, and `viz/design/screens_feed/` holds
screenshots of it (`viz/design/screens/` has the earlier stage layout).

To host it yourself, run `python -m viz.server` with `HOST=0.0.0.0`; the port
comes from `PORT` (default 8000). On Render: a Python Web Service with build
command `python --version` and start command `python -m viz.server`.

## Tests
`pytest -q` runs 55 tests in `tests/`:

| File | Checks |
| --- | --- |
| `test_fabric.py` | `DnsMessage` replies, `FakeFabric` delivery, observers, port reservation |
| `test_real_fabric.py` | `RealFabric` timing: resolver reply delayed, flood immediate and rate-limited |
| `test_resolver.py` | the mock resolver's answer (the worked example) |
| `test_cache_TEMPLATE.py` | `DnsCache` storage, TTL expiry, flush (started from the template, kept its name) |
| `test_stub.py` | `ClientStub`: lookups, cache hits, timeouts, late replies, abort after 5 wrong TXIDs, retries, uncached lookups, verifier hook |
| `test_attacker.py` | off-path flood: one reply per TXID, only the target port, TXID-space bounds |
| `test_malware.py` | port reservation and release, triggering lookups, signalling the attacker |
| `test_mitigator.py` | verify-before-trust: agreeing repeats accepted, disagreeing ones rejected, unverified writes withheld |
| `test_runner.py` | end-to-end verdicts (poisoned, blocked, inconclusive), guess counting, verification lookups flooded, no flood on the later visit |
| `test_trace.py` | the visualizer's event recorder (including full-mode compression) and the server's JSON API |

## License
See [`LICENSE`](LICENSE).
