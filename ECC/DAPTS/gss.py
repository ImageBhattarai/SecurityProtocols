# gss.py
from dataclasses import dataclass
from tinyec import registry
import hashlib
import os
from typing import Dict, Tuple, Any
import time
from tinyec.ec import Point


@dataclass
class PublicParams:
    curve_name: str
    IDgss: bytes
    PUgss: bytes  # encoded EC point
    hash_name: str = "sha256"


class GSS:

    def __init__(self, curve_name: str = "secp256r1"):
        self.curve = registry.get_curve(curve_name)
        self.G = self.curve.g
        self.curve_name = curve_name

        self.IDgss = os.urandom(16)
        self.PRgss = self._rand_scalar()
        self.PUgss_pt = self.PRgss * self.G
        self.PUgss = self._encode_point(self.PUgss_pt)

        # DBs
        self.user_db: Dict[bytes, Dict[str, Any]] = {}  
        self.drone_db: Dict[bytes, bytes] = {}         

    def _h(self, data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    def _rand_scalar(self) -> int:
        n = self.curve.field.n
        x = int.from_bytes(os.urandom(32), "big") % n
        return x if x != 0 else 1

    def _encode_point(self, P) -> bytes:
        size = (self.curve.field.p.bit_length() + 7) // 8
        return b"\x04" + int(P.x).to_bytes(size, "big") + int(P.y).to_bytes(size, "big")

    # ---- protocol functions ----
    def publish_parameters(self) -> PublicParams:
        return PublicParams(
            curve_name=self.curve_name,
            IDgss=self.IDgss,
            PUgss=self.PUgss,
            hash_name="sha256",
        )
    
    def _decode_point(self, b: bytes) -> Point:

        if len(b) < 1 or b[0] != 0x04:
            raise ValueError("Expected uncompressed point (0x04 prefix)")

        size = (self.curve.field.p.bit_length() + 7) // 8
        if len(b) != 1 + 2 * size:
            raise ValueError(f"Bad point length: got {len(b)}, expected {1 + 2*size}")

        x = int.from_bytes(b[1:1 + size], "big")
        y = int.from_bytes(b[1 + size:1 + 2 * size], "big")
        return Point(self.curve, x, y)

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def provision_drone(self) -> Dict[str, bytes]:

        IDDj = os.urandom(16)
        CDj = os.urandom(16)

        RDj = self.puf(CDj)

        self.drone_db[IDDj] = RDj

        return {"IDDj": IDDj, "CDj": CDj, "IDgss": self.IDgss}

    def puf(self, challenge: bytes) -> bytes:
        return bytes((b + 1) & 0xFF for b in challenge)
    
    # ---- USER REGISTRATION (UR2 receive) ----

    def process_user_registration(self, msg):

        if msg.PIDUi in self.user_db:
            return {"status": "rejected", "reason": "PIDUi already registered"}

        A1 = self._h(msg.PIDUi + self.IDgss + self.PRgss.to_bytes(32, "big"))

        # store user record
        self.user_db[msg.PIDUi] = {
            "PUUi": msg.PUUi,
            "A1": A1,
        }

        return {"status": "accepted", "A1": A1, "IDgss": self.IDgss}
    
    def process_msg1(self, msg1: dict, delta_t: int = 60):

        U2 = msg1["U2"]
        U4 = msg1["U4"]
        U5 = msg1["U5"]
        U6 = msg1["U6"]
        U7 = msg1["U7"]
        TIDUi = msg1["TIDUi"]
        T1 = msg1["T1"]

        # ---------- Freshness check ----------
        T1_recv = int.from_bytes(T1, "big")
        T1_now = int(time.time())

        if abs(T1_now - T1_recv) > delta_t:
            return {"status": "rejected", "reason": "stale"}

        # ---------- Decode U2 ----------
        U2_pt = self._decode_point(U2)

        # ---------- U3' = PRgss * U2 ----------
        U3p_pt = self.PRgss * U2_pt

        size = (self.curve.field.p.bit_length() + 7) // 8
        U3x = int(U3p_pt.x).to_bytes(size, "big")
        U3y = int(U3p_pt.y).to_bytes(size, "big")

        # ---------- r2' ----------
        h1 = self._h(self.IDgss + U3x + T1)
        #r2p = bytes(x ^ y for x, y in zip(h1, U4))
        r2p = self._xor_bytes(h1, U4)

        h2 = self._h(TIDUi + self.IDgss + U3y + T1)
        IDDj = bytes(x ^ y for x, y in zip(U5, h2[:len(U5)]))

        hr2 = self._h(r2p)
        PIDUi = bytes(x ^ y for x, y in zip(TIDUi, hr2[:len(TIDUi)]))

        if PIDUi not in self.user_db:
            return {"status": "rejected", "reason": "unknown user"}

        if IDDj not in self.drone_db:
            return {"status": "rejected", "reason": "unknown drone"}

        PUUi = self.user_db[PIDUi]["PUUi"]
        #RDj = self.drone_db[IDDj]["RDj"]
        RDj = self.drone_db[IDDj]


        self._aka = {
            "PIDUi": PIDUi,
            "IDDj": IDDj,
            "PUUi": PUUi,
            "RDj": RDj,
            "r2p": r2p,
            "U3x": U3x,
            "U3y": U3y,
            "T1": T1,
            "U2": U2,
            "U6": U6,
            "U7": U7,
        }

        return {"status": "accepted"}


    def aka4_verify_user(self):
     
        if not hasattr(self, "_aka"):
            raise RuntimeError("AKA3 must succeed first")

        ctx = self._aka

        PIDUi = ctx["PIDUi"]
        IDDj = ctx["IDDj"]
        PUUi_bytes = ctx["PUUi"]
        r2p = ctx["r2p"]
        T1 = ctx["T1"]
        U6 = ctx["U6"]
        U7 = ctx["U7"]

        # ----- Decode PUUi -----
        PUUi_pt = self._decode_point(PUUi_bytes)

        # ----- U1' = PRgss * PUUi -----
        U1p_pt = self.PRgss * PUUi_pt
        U1p = self._encode_point(U1p_pt)

        # ----- h(r2) = h(PIDUi||IDgss||U1'||T1) XOR U6 -----
        h_val = self._h(PIDUi + self.IDgss + U1p + T1)
        hr2 = self._xor_bytes(h_val, U6)

        # ----- Check h(r2') == h(r2) -----
        if self._h(r2p) != hr2:
            return {"status": "rejected", "reason": "r2 mismatch"}

        # ----- U7' = h(PIDUi||IDgss||U1'||h(r2)||IDDj||T1) -----
        U7p = self._h(PIDUi + self.IDgss + U1p + hr2 + IDDj + T1)

        if U7p != U7:
            return {"status": "rejected", "reason": "U7 mismatch"}

        # Store for later steps
        ctx["U1p"] = U1p
        ctx["hr2"] = hr2

        return {"status": "accepted"}
    
    def aka5_build_msg2(self) -> dict:

        if not hasattr(self, "_aka"):
            raise RuntimeError("AKA3/AKA4 must succeed before AKA5")

        ctx = self._aka
        PIDUi = ctx["PIDUi"]
        IDDj = ctx["IDDj"]
        RDj = ctx["RDj"]
        hr2 = ctx["hr2"] 

        r3 = os.urandom(32)
        T2 = int(time.time()).to_bytes(8, "big")
        hr3 = self._h(r3)

        # U8
        h8 = self._h(self.IDgss + IDDj + RDj + T2)
        U8 = self._xor_bytes(h8, r3)

        # U9
        U9 = self._xor_bytes(PIDUi, hr3[:len(PIDUi)])

        # U10
        h10 = self._h(IDDj + PIDUi + RDj + T2)
        U10 = self._xor_bytes(h10, hr2[:len(h10)])

        # U11
        U11 = self._h(self.IDgss + IDDj + PIDUi + RDj + hr3 + hr2 + T2)

        # store for later steps
        ctx["r3"] = r3
        ctx["hr3"] = hr3
        ctx["T2"] = T2

        return {"U8": U8, "U9": U9, "U10": U10, "U11": U11, "T2": T2}
