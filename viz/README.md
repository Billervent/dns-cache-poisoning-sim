# Visualizer

Replays a recorded run of the real simulation in the browser. Standard library
only, works offline. Run from the repo root (next to `run.py`):

    python -m viz.server        # then open http://localhost:8000

On the page: tick "Defense ON" or not, pick the TXID space (scaled 256, or the
full 16-bit 65,536), and press "Run simulation". Full runs show a live lookup
counter while they run, then replay the first and final lookups; the lookups in
between are summarised in one log line.

- `trace.py`  calls `dns_demo.harness.runner.simulate()` and records every event
  it emits, so the page shows exactly what `python run.py` does
- `server.py` serves the page, `/api/run` (`mode=demo|full`, `defense=0|1`) and
  `/api/progress`
- `index.html` the replay UI (play/pause, step, next lookup, scrub, speed, event log)

Set `PORT` to use a port other than 8000.
