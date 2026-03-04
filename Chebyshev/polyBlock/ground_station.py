# ground_station.py
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class SystemParams:
    p: int          # large prime modulus
    x: int          # base element (represents x in [-1,1] from paper, simulated in mod group)
    hash_name: str  # e.g., "sha256"


class GroundStation:
    """
    Implements System Initialization from the paper (IV.C.1).
    Gj selects T(n)(x), selects H, chooses private key PRG_j, and computes public PUG_j.
    """
    def __init__(self, gs_id: str):
        self.gs_id = gs_id

        # Secret (kept private)
        self._prg: int | None = None  # PRG_j

        # Public
        self.pug: int | None = None   # PUG_j = T(PRG_j)(x)
        self.params: SystemParams | None = None

    # ---------------------------
    # Entity-local helper functions
    # ---------------------------
    @staticmethod
    def _H(*parts: bytes) -> bytes:
        """One-way hash H: {0,1}* -> {0,1}^m (we use SHA-256 => m=256 bits)."""
        h = hashlib.sha256()
        for part in parts:
            h.update(part)
        return h.digest()

    @staticmethod
    def _T(k: int, x: int, p: int) -> int:
        if k < 0:
            raise ValueError("k must be non-negative")
        return pow(x, k, p)

    # ---------------------------
    # Protocol step: System Initialization
    # ---------------------------
    def system_initialization(self, *, p: int, x: int) -> None:
        if not (1 < x < p):
            raise ValueError("Require 1 < x < p")

        self.params = SystemParams(p=p, x=x, hash_name="sha256")

        # Choose private key PRG_j (random in [2, p-2])
        self._prg = secrets.randbelow(p - 3) + 2

        # Compute public key PUG_j
        self.pug = self._T(self._prg, x, p)

    def _xor(self, a: bytes, b: bytes) -> bytes:
        """XOR two byte arrays (pads shorter with zeros)."""
        length = max(len(a), len(b))
        a = a.ljust(length, b"\0")
        b = b.ljust(length, b"\0")
        return bytes(x ^ y for x, y in zip(a, b))

    def _decode_int_bytes(self, raw: bytes) -> int:
        """
        Our Drone encoded r_next as ASCII digits (str(r_next).encode()).
        After XOR-unmask, we rstrip null padding and parse int.
        """
        s = raw.rstrip(b"\0").decode("utf-8")
        return int(s)

    # Optional: getters (no secret leakage)
    def get_public_info(self) -> dict:
        if self.params is None or self.pug is None:
            raise RuntimeError("System not initialized")
        return {
            "gs_id": self.gs_id,
            "params": self.params,
            "PUG": self.pug,
        }

    # Later phases will need PRG for computations, but keep it internal.
    def _get_private_prg(self) -> int:
        if self._prg is None:
            raise RuntimeError("System not initialized")
        return self._prg
    
    def verify_and_respond(self, req: dict, ledger, *, gk_id: str | None = None) -> dict:
        if self.params is None or self.pug is None:
            raise RuntimeError("GS not initialized")

        p = self.params.p
        PID = req["PID"]             # bytes
        PU_i_pol = req["PU_pol"]     # int
        H_i1 = req["H_i1"]           # bytes
        H_i2 = req["H_i2"]           # bytes
        H_i3 = req["H_i3"]           # bytes

        # Step 11: RID' = H_i1 XOR H(PID || PU_i_pol)
        mask1 = self._H(PID, str(PU_i_pol).encode())
        RID_bytes = self._xor(H_i1, mask1).rstrip(b"\0")
        try:
            RID_prime = RID_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return {"ok": False, "error": "RID decode failed", "rep": None, "SK": None}

        # Step 12: validate RID' via blockchain (smart contract lookup)
        if not ledger.has_rid(RID_prime):
            return {"ok": False, "error": "RID not found in blockchain", "rep": None, "SK": None}

        rec = ledger.get_by_rid(RID_prime)
        PT_i = rec.PT

        # Step 13: r_next' = H_i2 XOR H(PID || PU_i_pol || RID')
        mask2 = self._H(PID, str(PU_i_pol).encode(), RID_prime.encode())
        r_next_bytes = self._xor(H_i2, mask2)
        try:
            r_i_next = self._decode_int_bytes(r_next_bytes)
        except Exception:
            return {"ok": False, "error": "r_next decode failed", "rep": None, "SK": None}

        # Step 14: PR_k^pol = T(PRG_k)(PU_i^pol)
        prg = self._get_private_prg()
        PR_k_pol = self._T(prg, PU_i_pol, p)

        # Step 15: compute H'_i3
        H_i3_prime = self._H(
            PID,
            str(PU_i_pol).encode(),
            RID_prime.encode(),
            str(r_i_next).encode(),
            str(PR_k_pol).encode(),
        )

        # Step 16: verify H'_i3 == H_i3
        if H_i3_prime != H_i3:
            return {"ok": False, "error": "H_i3 verification failed", "rep": None, "SK": None}

        # Step 17: choose r_k^(ts+2) and compute PU_k^pol = T(r_k * PRG_k)(PT_i)
        r_k = secrets.randbelow(10**12)
        exp_k = r_k * prg
        PU_k_pol = self._T(exp_k, self.params.x, p)  # <-- use base x

        # Step 18: H_k1 = H(G_k || PID || r_next || PU_k^pol)
        gk_label = (gk_id or self.gs_id).encode()
        H_k1 = self._H(gk_label, PID, str(r_i_next).encode(), str(PU_k_pol).encode())

        # Step 19: rep = {PID, PU_k^pol, H_k1}
        rep = {"PID": PID, "PU_k_pol": PU_k_pol, "H_k1": H_k1}

        # Step 20: SK_k,i = T(r_k * PRG_k)(PU_i^pol)
        SK = self._T(exp_k, PU_i_pol, p)

        return {"ok": True, "error": None, "rep": rep, "SK": SK}