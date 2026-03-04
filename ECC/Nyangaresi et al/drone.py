# drone.py
import os
import base64
import hashlib
from typing import Optional

from tinyec import registry
from tinyec.ec import Point
import time



class Drone:
    def __init__(self, public_params, IDi: bytes | None = None):
        self.pub = public_params
        self.curve = registry.get_curve("secp256r1")  # P-256 / SECP256R1
        self.P = self.curve.g

        # Step 1 values
        self.IDi = IDi or os.urandom(16)
        self.SD = os.urandom(32)

        # Will be set during Step 1
        self.D1: Optional[bytes] = None

        # Stored after Step 4
        self.Chi: Optional[bytes] = None
        self.Resi: Optional[bytes] = None
        self.D2: Optional[bytes] = None
        self.D3: Optional[bytes] = None
        self.D4: Optional[bytes] = None

    # ---------------- helpers (inside entity file) ----------------
    @staticmethod
    def _b64e(b: bytes) -> str:
        return base64.b64encode(b).decode()

    @staticmethod
    def _b64d(s: str) -> bytes:
        return base64.b64decode(s.encode())

    @staticmethod
    def _h(data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    @staticmethod
    def _xor(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    @staticmethod
    def puf(challenge: bytes) -> bytes:
        # your rule: response = challenge + 1 (wrap to same length)
        nbits = 8 * len(challenge)
        x = int.from_bytes(challenge, "big")
        y = (x + 1) % (1 << nbits)
        return y.to_bytes(len(challenge), "big")

    def _encode_point(self, pt) -> bytes:
        # uncompressed: 0x04 || x(32) || y(32)
        return b"\x04" + int(pt.x).to_bytes(32, "big") + int(pt.y).to_bytes(32, "big")

    def _decode_point(self, b: bytes):
        if len(b) != 65 or b[0] != 0x04:
            raise ValueError("Expected 65-byte uncompressed point")
        x = int.from_bytes(b[1:33], "big")
        y = int.from_bytes(b[33:65], "big")
        return Point(self.curve, x, y)

    # ---------------- Step 1 ----------------
    def create_reg1(self) -> dict:
        sd_int = int.from_bytes(self.SD, "big") % self.curve.field.n
        if sd_int == 0:
            sd_int = 1

        D1_point = sd_int * self.P
        D1 = self._encode_point(D1_point)
        self.D1 = D1

        PIDi = self._xor(self.IDi, self.SD[:len(self.IDi)])

        return {"D1": self._b64e(D1), "IDi": self._b64e(self.IDi), "PIDi": self._b64e(PIDi)}

    # ---------------- Step 4 ----------------
    def finish_registration_step4(self, reg2: dict) -> bool:
        if self.D1 is None:
            raise RuntimeError("Call create_reg1() first so D1 is set")

        D2 = self._b64d(reg2["D2"])
        D3 = self._b64d(reg2["D3"])
        PTU = base64.b64decode(self.pub.PTU_b64.encode())

        D2_point = self._decode_point(D2)
        PTU_point = self._decode_point(PTU)

        D3_int = int.from_bytes(D3, "big") % self.curve.field.n
        h_int = int.from_bytes(self._h(self.IDi + self.D1 + D2), "big") % self.curve.field.n

        left = D3_int * self.P
        right = (h_int * PTU_point) + D2_point

        if left != right:
            return False

        # Chi = os.urandom(16)
        # Resi = self.puf(Chi)
        # D4 = self._xor(Resi, self.SD[:len(Resi)])
        Chi = os.urandom(len(self.SD))          # 32 bytes
        Resi = self.puf(Chi)                    # 32 bytes
        D4 = self._xor(Resi, self.SD)           # XOR full SD


        self.Chi = Chi
        self.Resi = Resi
        self.D2 = D2
        self.D3 = D3
        self.D4 = D4
        return True
    
    def create_dreq(self) -> dict:

        if self.D1 is None or self.D2 is None or self.D3 is None:
            raise RuntimeError("Drone registration must be completed first")

        PIDi = self._xor(self.IDi, self.SD[:len(self.IDi)])

        return {
            "PIDi": self._b64e(PIDi),
            "D1": self._b64e(self.D1),
            "D2": self._b64e(self.D2),
            "D3": self._b64e(self.D3),
        }


    def _now_ts_bytes(self) -> bytes:
        return int(time.time()).to_bytes(8, "big")


    def _decode_point_te(self, b: bytes) -> Point:
        # tinyec Point constructor (compat)
        if len(b) != 65 or b[0] != 0x04:
            raise ValueError("Expected 65-byte uncompressed point")
        x = int.from_bytes(b[1:33], "big")
        y = int.from_bytes(b[33:65], "big")
        return Point(self.curve, x, y)
    
 
    def process_gres_step4(self, gres: dict, max_skew_seconds: int = 30, expected_pidj: bytes | None = None) -> bool:
        if self.Chi is None or self.D4 is None or self.Resi is None:
            raise RuntimeError("Drone registration Step 4 must be completed (Chi/Resi/D4 missing)")

        G2 = self._b64d(gres["G2"])
        G4 = self._b64d(gres["G4"])
        G5 = self._b64d(gres["G5"])
        G6 = self._b64d(gres["G6"])
        ts1 = self._b64d(gres["ts1"])

        self.G2 = G2
        self.G4 = G4
        self.G5 = G5
        self.G6 = G6
        self.ts1 = ts1


        # freshness
        ts1_int = int.from_bytes(ts1, "big")
        ts2_int = int(time.time())
        if abs(ts2_int - ts1_int) > max_skew_seconds:
            print("FAIL: freshness")
            return False

        # SD recovery
        SD_rec = self._xor(self.Resi, self.D4)
        sd_int = int.from_bytes(SD_rec, "big") % self.curve.field.n
        if sd_int == 0:
            sd_int = 1

        # PIDj recovery
        G4_pt = self._decode_point_te(G4)
        shared_pt = sd_int * G4_pt
        shared_bytes = self._encode_point(shared_pt)

        h_val = self._h(shared_bytes + ts1)
        PIDj = self._xor(h_val[:len(G6)], G6)

        print("Recovered PIDj:", base64.b64encode(PIDj).decode())
        if expected_pidj is not None:
            print("Expected  PIDj:", base64.b64encode(expected_pidj).decode())
            print("PIDj match? :", PIDj == expected_pidj)

        # final equation
        n = self.curve.field.n
        G5_int = int.from_bytes(G5, "big") % n
        left = G5_int * self.P

        PTU = base64.b64decode(self.pub.PTU_b64.encode())
        PTU_pt = self._decode_point_te(PTU)
        h_pidj = int.from_bytes(self._h(PIDj), "big") % n

        right = (h_pidj * PTU_pt) + self._decode_point_te(G4) + self._decode_point_te(G2)

        if left != right:
            print("FAIL: final equation")
            return False

        self.SD_recovered = SD_rec
        self.PIDj = PIDj
        self.ts1 = ts1
        return True

    def create_dauth1(self) -> dict:
        if not hasattr(self, "PIDj"):
            raise RuntimeError("Step 4 must succeed first")

        # rd2 random scalar
        n = self.curve.field.n
        rd2 = int.from_bytes(os.urandom(32), "big") % n
        if rd2 == 0:
            rd2 = 1

        # ----- D5 = P * rd2 -----
        D5_pt = rd2 * self.P
        D5 = self._encode_point(D5_pt)

        # ----- shared point G4 * rd2 -----
        #G4 = self._auth_ctx["G4"]
        G4 = self.G4
        G4_pt = self._decode_point_te(G4)
        shared_pt = rd2 * G4_pt
        shared_bytes = self._encode_point(shared_pt)

        # ----- SK_GD -----
        SK_GD = self._h(
            shared_bytes +
            G4 +
            D5 +
            self.PIDj +
            self.IDi
        )

        # ----- timestamp ts3 -----
        ts3 = int(time.time()).to_bytes(8, "big")

        # ----- D6 -----
        D6 = self._h(SK_GD + self.PIDj + self.IDi + ts3)

        # store session key if needed later
        self.SK_GD = SK_GD
        #self._auth_ctx["rd2"] = rd2
        #self._auth_ctx["ts3"] = ts3

        return {
            "PIDj": self._b64e(self.PIDj),
            "D5": self._b64e(D5),
            "D6": self._b64e(D6),
            "ts3": self._b64e(ts3),
        }