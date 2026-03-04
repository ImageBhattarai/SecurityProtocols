# server.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Any
import hashlib
import secrets
import time

from tinyec import registry
from tinyec.ec import Point


def _xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor requires equal-length byte strings")
    return bytes(x ^ y for x, y in zip(a, b))

def _bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")

def _int_to_fixed_bytes(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")

def h_bytes(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()

def point_to_bytes(P: Point) -> bytes:
    # uncompressed form: x||y
    xb = int(P.x).to_bytes((int(P.x).bit_length() + 7) // 8 or 1, "big")
    yb = int(P.y).to_bytes((int(P.y).bit_length() + 7) // 8 or 1, "big")
    return b"|".join([xb, yb])


class SmartGridServer:

    def __init__(self, curve_name: str = "secp256r1") -> None:
        self.curve = registry.get_curve(curve_name)
        self.p = self.curve.field.p
        self.g = self.curve.g          # generator
        self.P = self.curve.g       
        self.x: int | None = None
        self.PKS: Point | None = None
        self.user_db: dict[str, dict[str, Any]] = {}
        self._y_counter: int = 0
        self.IDs: str = secrets.token_hex(8) 

    def initialize(self) -> Dict[str, Any]:
        n = self.curve.field.n
        self.x = secrets.randbelow(n - 1) + 1
        self.PKS = self.x * self.P

        return {
            "curve_name": self.curve.name,
            "p": self.p,
            "g": self.g,
            "P": self.P,
            "PKS": self.PKS,
            "h": "SHA-256",
        }

    def process_registration_step2(self, msg1: Dict[str, Any], delta_t: int = 5) -> Dict[str, Any]:

        if self.x is None or self.P is None or self.g is None:
            raise RuntimeError("Server not initialized")

        IDi = msg1["IDi"]
        R1: bytes = msg1["R1"]
        t_RG1: int = msg1["t_RG1"]

        t_RG2 = int(time.time())
        if (t_RG2 - t_RG1) > delta_t:
            raise ValueError("Registration timestamp check failed")

        self._y_counter += 1
        y = self._y_counter

        x_bytes = _int_to_fixed_bytes(self.x, 32)
        y_bytes = _int_to_fixed_bytes(y, 32)
        R2 = h_bytes(IDi.encode("utf-8"), x_bytes, y_bytes)  # 32 bytes

        R3 = _xor(R2, R1)

        self.user_db[IDi] = {
            "R3": R3,
            "y": y,
            "g": self.g,
            "h": "SHA-256",
        }

        return {
            "R3": R3,
            "y": y,
            "g": self.g,
            "h": "SHA-256",
            "t_RG2": t_RG2,
        }
    

    def process_login_step2(self, msg_a1: Dict[str, Any], delta_t: int = 5) -> Dict[str, Any]:

        if self.x is None or self.g is None or self.PKS is None:
            raise RuntimeError("Server not initialized")
        if not hasattr(self, "user_db") or not self.user_db:
            raise RuntimeError("No registered users in server DB")

        S1: bytes = msg_a1["S1"]
        IDU1: bytes = msg_a1["IDU1"]
        Ug = msg_a1["Ug"]
        t1: int = msg_a1["t1"]

        t2 = int(time.time())
        if (t2 - t1) > delta_t:
            raise ValueError("Login timestamp check failed")

        matched_rec: dict[str, Any] | None = None
        matched_R1: bytes | None = None
        matched_IDU_bytes: bytes | None = None

        t1_bytes_8 = t1.to_bytes(8, "big")

        for IDi, rec in self.user_db.items():
            R3: bytes = rec["R3"]
            y: int = rec["y"]

            x_bytes = _int_to_fixed_bytes(self.x, 32)
            y_bytes = _int_to_fixed_bytes(y, 32)
            R2 = h_bytes(IDi.encode("utf-8"), x_bytes, y_bytes)  
            R1 = _xor(R2, R3)                                    

            mask = _xor(R1[:len(IDU1)], t1.to_bytes(len(IDU1), "big"))
            IDU_star_bytes = _xor(IDU1, mask)

            # S1* = h(IDU* || R1 || t1)
            S1_star = h_bytes(IDU_star_bytes, R1, t1_bytes_8)

            if S1_star == S1:
                matched_rec = rec
                matched_R1 = R1
                matched_IDU_bytes = IDU_star_bytes
                break

        if matched_rec is None or matched_R1 is None or matched_IDU_bytes is None:
            raise ValueError("Login failed: S1 verification failed")

        R3 = matched_rec["R3"]

        curve = self.g.curve
        q = curve.field.n
        s = secrets.randbelow(q - 1) + 1

        t3 = int(time.time())
        t3_bytes_8 = t3.to_bytes(8, "big")

        # S2 = h(IDs || R3 || t2)
        S2 = h_bytes(self.IDs.encode("utf-8"), R3, t2.to_bytes(8, "big"))

        # s.g
        sg = s * self.g

        # u.s.g == s*(u*g) == s*Ug
        usg = s * Ug

        xg = self.PKS

        r3_scalar = (_bytes_to_int(R3) % (q - 1)) + 1
        r3g = r3_scalar * self.g

        # SK_SU = h(IDU* || IDs || S1* || S2 || R3.g || u.s.g || x.g || t3)
        SK_SU = h_bytes(
            matched_IDU_bytes,
            self.IDs.encode("utf-8"),
            S1,  # S1* == received S1
            S2,
            point_to_bytes(r3g),
            point_to_bytes(usg),
            point_to_bytes(xg),
            t3_bytes_8,
        )

        IDs_bytes = self.IDs.encode("utf-8")
        mask_ids = _xor(R3[:len(IDs_bytes)], t3.to_bytes(len(IDs_bytes), "big"))
        IDS1 = _xor(IDs_bytes, mask_ids)

        matched_rec["SK_SU"] = SK_SU
        matched_rec["last_t3"] = t3
        matched_rec["last_t2"] = t2

        return {
            "S2": S2,
            "IDS1": IDS1,
            "sg": sg,
            "t3": t3,
        }
