"""One command to run the demo.

    python run.py                # attack, no defense  -> CACHE POISONED
    python run.py --defense      # defense on          -> ATTACK BLOCKED

(Works fully once all modules are implemented. Day 1 it will raise
NotImplementedError from the first unfinished module — that's expected.)
"""
import argparse
from dns_demo.harness.config import Config
from dns_demo.harness.runner import run

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--defense", action="store_true")
    ap.add_argument("--rtt", type=int, default=20)
    ap.add_argument("--pps", type=int, default=10000)
    ap.add_argument("--txid-space", type=int, default=256,
                    help="TXID guessing space (256 = snappy scaled brute force; "
                         "65536 = full 16-bit, see simulate.py for honest cost)")
    args = ap.parse_args()
    run(Config(defense_on=args.defense, rtt_ms=args.rtt, attacker_pps=args.pps,
               txid_space=args.txid_space))
