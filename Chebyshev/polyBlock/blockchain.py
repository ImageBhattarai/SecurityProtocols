# blockchain.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple


@dataclass(frozen=True)
class LedgerRecord:
    RID: str
    PT: int  # public token PTi


class PrivateBlockchain:
    """
    Minimal private ledger to store {RIDi, PTi} as per paper IV.C.2 step (7).
    We'll treat this as "smart contract" storage for lookups.
    """
    def __init__(self):
        # key by RID for now (later we can also index by pseudonym if needed)
        self._by_rid: Dict[str, LedgerRecord] = {}

    # helper functions can live here (entity-local), but we don't need crypto in this file yet.

    def put_registration(self, RID: str, PT: int) -> None:
        self._by_rid[RID] = LedgerRecord(RID=RID, PT=PT)

    def has_rid(self, RID: str) -> bool:
        return RID in self._by_rid

    def get_by_rid(self, RID: str) -> LedgerRecord:
        return self._by_rid[RID]