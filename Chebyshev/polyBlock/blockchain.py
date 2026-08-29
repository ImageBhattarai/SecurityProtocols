# blockchain.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple


@dataclass(frozen=True)
class LedgerRecord:
    RID: str
    PT: int  # public token PTi


class PrivateBlockchain:

    def __init__(self):
        self._by_rid: Dict[str, LedgerRecord] = {}

    def put_registration(self, RID: str, PT: int) -> None:
        self._by_rid[RID] = LedgerRecord(RID=RID, PT=PT)

    def has_rid(self, RID: str) -> bool:
        return RID in self._by_rid

    def get_by_rid(self, RID: str) -> LedgerRecord:
        return self._by_rid[RID]