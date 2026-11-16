"""M4 OWNS THIS. The Detector sniffs the Fabric via observe().

Contract:
  - subscribe(fabric): fabric.observe(self._on_traffic)
  - two attack signatures:
      1. many responses with the WRONG txid for a pending query (the flood)
      2. the port-reservation signature (almost all ports reserved)
  - attack_detected() -> bool, so the Mitigator can react.
"""
from ..fabric.fabric import BaseFabric


class Detector:
    def __init__(self, wrong_txid_threshold: int = 10):
        self.wrong_txid_threshold = wrong_txid_threshold
        self._wrong_count = 0
        self._tripped = False

    def subscribe(self, fabric: BaseFabric) -> None:
        raise NotImplementedError("M4: fabric.observe(self._on_traffic)")

    def _on_traffic(self, msg) -> None:
        raise NotImplementedError(
            "M4: count wrong-txid responses; trip when over threshold")

    def attack_detected(self) -> bool:
        return self._tripped
