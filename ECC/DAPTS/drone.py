# drone.py
from dataclasses import dataclass
from tinyec import registry
import hashlib
import time
import os


@dataclass
class DronePreload:
    IDDj: bytes
    CDj: bytes
    IDgss: bytes


class Drone:
    def __init__(self, public_params, preload: DronePreload):
        self.public = public_params
        self.curve = registry.get_curve(public_params.curve_name)

        self.IDDj = preload.IDDj
        self.CDj = preload.CDj
        self.IDgss = preload.IDgss

        # Later phases will use this
        self.RDj = None 

    # ---- helpers (stay in-file per your rule) ----
    def _h(self, data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    # same PUF definition you asked for
    def puf(self, challenge: bytes) -> bytes:
        return bytes((b + 1) & 0xFF for b in challenge)

    def process_msg2_and_build_msg3(self, msg2: dict, delta_t: int = 60) -> dict:
        U8 = msg2["U8"]
        U9 = msg2["U9"]
        U10 = msg2["U10"]
        U11 = msg2["U11"]
        T2 = msg2["T2"]

        # ---- Freshness check ----
        T2_recv = int.from_bytes(T2, "big")
        T2_now = int(time.time())
        if abs(T2_now - T2_recv) > delta_t:
            return {"status": "rejected", "reason": "stale"}

        # Drone must know its own IDDj and RDj from pre-deployment
        if not hasattr(self, "IDDj") or self.IDDj is None:
            raise RuntimeError("Drone missing IDDj")
        if not hasattr(self, "RDj") or self.RDj is None:
            if hasattr(self, "CDj") and self.CDj is not None:
                self.RDj = self.puf(self.CDj)
            else:
                raise RuntimeError("Drone missing RDj and CDj")

        IDDj = self.IDDj
        RDj = self.RDj
        IDgss = self.IDgss  # preloaded

        # ---- r3' = h(IDgss||IDDj||RDj||T2) XOR U8 ----
        h8 = self._h(IDgss + IDDj + RDj + T2)
        r3p = self._xor_bytes(h8, U8)
        hr3p = self._h(r3p)

        # ---- PIDUi = U9 XOR h(r3') ----
        PIDUi = self._xor_bytes(U9, hr3p[:len(U9)])

        # ---- h(r2) = h(IDDj||PIDUi||RDj||T2) XOR U10 ----
        h10 = self._h(IDDj + PIDUi + RDj + T2)
        hr2 = self._xor_bytes(h10, U10)

        U11p = self._h(IDgss + IDDj + PIDUi + RDj + hr3p + hr2 + T2)
        if U11p != U11:
            return {"status": "rejected", "reason": "U11 mismatch"}

        r4 = os.urandom(32)
        T3 = int(time.time()).to_bytes(8, "big")

        # ---- U12 = h(r4 || RDj) ----
        U12 = self._h(r4 + RDj)

        # ---- SKDU = h(IDDj || PIDUi || U12 || T3) ----
        SKDU = self._h(IDDj + PIDUi + U12 + T3)

        # ---- U13 = h(SKDU || h(r2) || T3) ----
        U13 = self._h(SKDU + hr2 + T3)

        # ---- U14 = U12 XOR h(IDDj || PIDUi || h(r2) || T3) ----
        h14 = self._h(IDDj + PIDUi + hr2 + T3)
        U14 = self._xor_bytes(U12, h14)

        # Store state for later (optional, for AKA7 checks)
        self._aka = {
            "PIDUi": PIDUi,
            "hr2": hr2,
            "SKDU": SKDU,
            "U12": U12,
            "T3": T3,
            "U10": U10,
        }

        # MSG3 = {U13, U14, U10, T3}
        return {"status": "accepted", "U13": U13, "U14": U14, "U10": U10, "T3": T3}