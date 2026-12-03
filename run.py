"""Run one attack scenario from the command line.

    python run.py                # attack, no defense  -> CACHE POISONED
    python run.py --defense      # defense on          -> ATTACK BLOCKED
    python run.py --full         # real 16-bit TXID space (65536)
"""
import argparse
from dns_demo.harness.config import Config, full_txid
from dns_demo.harness.runner import run

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--defense", action="store_true")
    ap.add_argument("--full", action="store_true",
                    help="use the real 16-bit TXID space (65536) with max-attempts 100000; "
                         "overrides --txid-space and --max-attempts")
    ap.add_argument("--rtt", type=int, default=20)
    ap.add_argument("--pps", type=int, default=10000)
    ap.add_argument("--txid-space", type=int, default=256,
                    help="TXID guessing space (default 256, scaled for a quick demo; "
                         "the real field is 65536, see --full)")
    ap.add_argument("--max-attempts", type=int, default=5000,
                    help="max victim lookups before giving up (default 5000; "
                         "enough for txid-space up to ~1000)")
    args = ap.parse_args()
    cfg = Config(defense_on=args.defense, rtt_ms=args.rtt, attacker_pps=args.pps,
                 txid_space=args.txid_space, max_attempts=args.max_attempts)
    run(full_txid(cfg) if args.full else cfg)
