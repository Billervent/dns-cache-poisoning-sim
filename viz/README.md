# Visualizer

Replays a recorded run of the real simulation of Alharbi et al., *Collaborative
Client-Side DNS Cache Poisoning Attack* (IEEE INFOCOM 2019) in the browser.
Standard library only, works offline (one HTML file, no CDNs or remote fonts).
Run from the repo root (next to `run.py`):

    python -m viz.server        # then open http://localhost:8000

Set `PORT` to use a port other than 8000.

## Using the page

- **Run:** "Run attack, no defense" or "Run attack, defense on". The mode
  control picks the TXID space: "Scaled demo" (256) or "Full 16-bit" (65,536).
  The labels come from the server. Reset returns to the idle state.
- **What you see:** a 4-step rail (malware reserves ports, victim looks up the
  bank, spoofed replies race the real reply, poisoned or rejected), a status
  bar with the outcome, a caption explaining each event, and a diagram of the
  victim's computer, the real resolver and the off-path attacker with packets
  moving between them. The right column shows the current lookup's wrong
  replies, running totals, ports held by the malware, the defense state and the
  victim's DNS cache.
- **Playback:** Demo mode plays a whole run in about 25 seconds (the first and
  final lookups slowly, the ones in between compressed). Detailed replay plays
  every event with a speed control. Both have play/pause, step back/forward,
  Next lookup, End, a scrubber and "Jump to step 1-4" (clicking a rail step
  does the same). Keyboard: space plays/pauses, arrow keys step.
- **Full mode:** the status bar shows a live count of lookups and guesses while
  the run is computed, then it replays the first and final lookups; the lookups
  in between are one compressed step.
- **Show code / details:** run parameters, the odds of a lookup being
  poisoned, a per-lookup history grid, and the event log with the code location
  that produced each event.
- Light/dark theme toggle (dark by default).

Every number on the page comes from the recorded run; nothing is hardcoded.
Times are simulated, not real-world network times.

## Files

- `trace.py` calls `dns_demo.harness.runner.simulate()` and records every event
  it emits, so the page shows exactly what `python run.py` does. Full runs keep
  only the first and final lookups and insert a `lookups_skipped` event.
- `server.py` serves the page and three endpoints:
  - `/api/run?mode=demo|full&defense=0|1` (optional `seed`, `txid_space`,
    `rtt`, `pps`, `max_attempts`) - runs the simulation and returns the events
    and summary
  - `/api/progress` - live lookup and guess counts for the run in progress
  - `/api/config` - the scaled and full TXID spaces, used for the mode labels
- `index.html` the replay UI.
- `design/d3_stage.png` the layout the page follows; `design/screens/` holds
  screenshots of the page (idle, mid-run, poisoned, blocked, full mode) at
  1600x1000, 150% zoom and 1100px wide.
