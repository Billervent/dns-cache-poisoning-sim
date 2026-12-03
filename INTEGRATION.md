# Integration notes (M5)

This branch brings the finished modules together on top of `main` and finishes
the harness so the demo of Alharbi et al., *Collaborative Client-Side DNS Cache
Poisoning Attack* (IEEE INFOCOM 2019) runs end to end:

```
python run.py            -> CACHE POISONED
python run.py --defense  -> ATTACK BLOCKED
python run.py --full     -> same scenario over the real 16-bit TXID space
```

Before this, the finished code lived on separate branches and `main` still had
the stub versions, so nothing could actually run. This branch merges them and
wires them up. The sections below describe the code as it is now; "Later
changes" lists what changed after the first merge.

## What was merged

Merged onto `main` in this order (each person stayed in their own files, so
there were no conflicts):

- `MariaFabric` -> `RealFabric` (timing) + `tests/test_real_fabric.py`
- `NatalieClient` -> `DnsCache`, `ClientStub` + `tests/test_stub.py`
- `IzzyDefence` -> `Detector`, `Mitigator`

The attacker and malware modules were already on `main`. A NAT module was also
on `main` at the time; it was later removed (`dns_demo/nat` deleted), since NAT
is out of scope for the Windows, no-NAT profile.

## The harness (my part)

`dns_demo/harness/runner.py` and `dns_demo/harness/config.py`.

`simulate()` runs the whole scenario and reports each step through an optional
`emit` callback (the visualizer records these events); `run()` calls it and
prints the report for the command line.

1. Stand up `RealFabric` and the mock resolver.
2. (defense on) subscribe the `Detector` before anything else, so its baseline
   is the full port table, and build the `Mitigator`.
3. Have the malware reserve every ephemeral port except the client's, so the
   client's source port is predictable (the paper's port-reservation step).
4. Drive the victim through repeated lookups. Each lookup is one `getaddrinfo`:
   the client picks a fresh TXID and sends its query, and the attacker floods
   spoofed replies at the known port. Windows aborts a lookup after 5 wrong
   replies, so the attacker only lands about 5 guesses per lookup and the victim
   has to keep retrying until a guess matches. The cache is flushed between
   lookups, which models the fact that any user can flush the Windows DNS cache
   to retry immediately. The malware paces the lookups so the flood stays within
   the attacker's bandwidth (`attacker_pps`).
5. After the attack, wait a few RTTs and have the victim look the name up again
   with no flood running. This shows what the cache really holds.
6. Print the verdict (CACHE POISONED, ATTACK BLOCKED, INCONCLUSIVE or ATTACK
   FAILED) plus metrics: lookups, guesses, detector state, rejected forgeries,
   timing.

The flood is sent from a fabric observer: as soon as the fabric carries a query
from the client, the attacker floods that query's port while the client is
waiting for its reply. Every client query is flooded, including the defense's
verification lookups (the worst case for the defense). No extra threads are
needed.

The defense is wired in without changing the client's cache calls:

- `_GuardedCache` wraps `DnsCache`. The client still just calls `cache.get()` /
  `cache.put()`; once the detector has tripped, the mitigator withholds any
  write that has not been verified. With no mitigator it is a pass-through.
- The client's `verifier` hook calls `Mitigator.verify_answer()`. Under attack,
  an answer is re-checked with 2 uncached repeat lookups, and it is trusted only
  if they agree. A forged answer is rejected (`LookupRejected`) and the agreed
  real answer is cached instead.

`dns_demo/harness/charts.py` sweeps the harness over the TXID space and plots
how many victim lookups the poison takes (the brute-force cost), saving
`poison_cost.png`. It averages several runs per point. matplotlib is imported
lazily, so the sweep and the printed table work without it; only the PNG needs
matplotlib installed. Run it with `python -m dns_demo.harness.charts`.

Config knobs (`dns_demo/harness/config.py`):

- `txid_space` (default 256) - the TXID guessing space for a demo run. The real
  field is 16-bit (65,536); scaling it down lets the brute force land in about
  50 lookups instead of about 13,000. The client and the attacker both read it,
  so they stay in step.
- `max_attempts` (default 5000) - a backstop on how many lookups the attack will
  drive before giving up (the verdict is then INCONCLUSIVE).
- `full_txid(cfg)` - the same scenario over the real 65,536 TXIDs, with
  `max_attempts` raised to 100,000. This is what `run.py --full` and the
  visualizer's full mode use.

## Changes I had to make outside the harness

Wiring the modules together surfaced three things that had to change in files I
do not own. They are called out here so the owners can review them.

### `dns_demo/fabric/fabric.py` - `RealFabric` timing

The original delayed any reply whose `src_port` was 53. The problem is the
off-path attacker spoofs `src_port` 53 as well (it has to, or the client
rejects the reply), so the flood was delayed exactly like the genuine resolver
reply and the race could never be won - the real answer always arrived at the
same time.

A spoofed reply and the real reply are meant to be indistinguishable by
content; that is the whole point of the attack. So the fabric can no longer tell
them apart by looking at the packet. It now tells them apart by where the reply
comes from:

- The resolver's reply is produced while the fabric is delivering the client's
  query to the resolver. It has made a round trip, so it pays the RTT delay.
- The attacker's flood is injected from outside any delivery. It has not made a
  round trip, so it is delivered immediately.

"Inside a delivery" is tracked with a per-thread recursion flag, so no field was
added to the frozen `DnsMessage` contract.

Two smaller fixes in the same file:

- Packets with no delay are now delivered synchronously instead of through a
  `threading.Timer`. A full flood was creating one timer (one thread) per
  packet, which does not scale.
- The token bucket now rate-limits the attacker's flood rather than the client's
  query, which is what it was meant to cap.

### `dns_demo/client/stub.py` - optional `txid_space`

Added an optional `txid_space` argument (default 65536). The client draws its
random TXID from `0 .. txid_space - 1`. With the default it behaves exactly as
before (full 16-bit), so the existing client tests are unaffected; the demo
passes a smaller value so the scaled-down brute force can actually land.

### `tests/test_real_fabric.py`

Updated to match the corrected timing model (resolver reply delayed, off-path
flood immediate, flood rate-limited, query immediate). The original also had a
test defined inside another test, so it never ran; that is fixed.

## Later changes

After the first merge:

- **Verification defense.** The mitigator now verifies answers with repeat
  lookups (`verify_answer`) instead of only withholding the cache write, so the
  real answer ends up cached. The client gained `resolve_uncached()`, a
  `verifier` hook and the `LookupRejected` exception for this. The detector's
  wrong-reply history now uses a deque, which keeps long defense runs fast.
- **Full 16-bit mode.** `full_txid()` in the config and `run.py --full`.
- **Visualizer.** `viz/` replays a recorded `simulate()` run in the browser;
  see [`viz/README.md`](viz/README.md).
- **NAT module removed** (out of scope).

## Tests

All 55 tests pass (`pytest -q`): fabric, real-fabric timing, resolver, cache,
client stub, attacker, malware, mitigator, runner (verdicts, guess counting,
verification flow) and the visualizer's trace recorder.

## Known simplifications

- The demo scales the TXID space down (`txid_space`) for speed. `--full` runs
  the honest 16-bit cost; it takes a few seconds.
- Simulated time only: no real network, so the printed times are not real-world
  attack times.
- The attacker always knows the client's port (the malware tells it) and floods
  every query, including verification lookups. This is the strongest attacker
  the scenario allows, so the defense is tested against the worst case.
