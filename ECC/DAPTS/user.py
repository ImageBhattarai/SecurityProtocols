# user.py
from dataclasses import dataclass
from tinyec import registry
import hashlib
import os
from tinyec.ec import Point
import time


@dataclass
class UserInitMessage:
    PIDUi: bytes
    PUUi: bytes


class User:
    """
    Implements UR1 and UR2
    """

    def __init__(self, public_params):
        self.public = public_params
        self.curve = registry.get_curve(public_params.curve_name)
        self.G = self.curve.g

        # UR1 selections
        self.IDUi = os.urandom(16)
        self.SIUi = os.urandom(16)  # secret info (not used yet)

        self.PRUi = self._rand_scalar()
        self.PUUi_pt = self.PRUi * self.G
        self.PUUi = self._encode_point(self.PUUi_pt)

        # UR2 random
        self.a1 = os.urandom(16)

        # computed
        self.PIDUi = None

    # -------- helpers --------
    def _h(self, data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    def _rand_scalar(self) -> int:
        n = self.curve.field.n
        x = int.from_bytes(os.urandom(32), "big") % n
        return x if x != 0 else 1

    def _encode_point(self, P) -> bytes:
        size = (self.curve.field.p.bit_length() + 7) // 8
        return b"\x04" + int(P.x).to_bytes(size, "big") + int(P.y).to_bytes(size, "big")

    # -------- UR1 + UR2 --------
    def create_registration_request(self) -> UserInitMessage:
        """
        Computes PIDUi = h(IDUi || a1)
        Returns ⟨PIDUi, PUUi⟩
        """
        self.PIDUi = self._h(self.IDUi + self.a1)

        return UserInitMessage(
            PIDUi=self.PIDUi,
            PUUi=self.PUUi,
        )

    def finalize_registration(self, resp: dict):

        if resp.get("status") != "accepted":
            raise RuntimeError(f"User registration rejected: {resp}")

        A1 = resp["A1"]
        IDgss = resp["IDgss"]

        # B1 = h(IDUi || SIUi) XOR a1
        B1 = bytes(x ^ y for x, y in zip(self._h(self.IDUi + self.SIUi), self.a1))

        # B2 = A1 XOR h(a1 || PIDUi || IDgss)
        B2 = bytes(x ^ y for x, y in zip(A1, self._h(self.a1 + self.PIDUi + IDgss)))

        # B3 = h(IDUi || A1 || a1)
        B3 = self._h(self.IDUi + A1 + self.a1)

        # store in "mobile device"
        self.mobile_device = {
            "B1": B1,
            "B2": B2,
            "B3": B3,
            "IDgss": IDgss,
        }

    def aka1_login(self, IDUi_in: bytes, SIUi_in: bytes):

        if not hasattr(self, "mobile_device"):
            raise RuntimeError("User must finish registration (UR4) first")

        B1 = self.mobile_device["B1"]
        B2 = self.mobile_device["B2"]
        B3 = self.mobile_device["B3"]
        IDgss = self.mobile_device["IDgss"]

        # a1' = h(IDUi||SIUi) XOR B1
        h_ids = self._h(IDUi_in + SIUi_in)
        a1_prime = bytes(x ^ y for x, y in zip(h_ids, B1))

        # PIDUi = h(IDUi||a1')
        PIDUi = self._h(IDUi_in + a1_prime)

        # A1' = B2 XOR h(a1'||PIDUi||IDgss)
        h_a = self._h(a1_prime + PIDUi + IDgss)
        A1_prime = bytes(x ^ y for x, y in zip(B2, h_a))

        # B3' = h(IDUi||A1'||a1')
        B3_prime = self._h(IDUi_in + A1_prime + a1_prime)

        if B3_prime != B3:
            return {"status": "rejected"}

        # store runtime session state for AKA2+
        self._aka = {
            "a1_prime": a1_prime,
            "PIDUi": PIDUi,
            "A1_prime": A1_prime,
        }

        return {"status": "accepted", "PIDUi": PIDUi, "A1_prime": A1_prime}
    

    def _decode_point(self, b: bytes) -> Point:
        if len(b) < 1 or b[0] != 0x04:
            raise ValueError("Expected uncompressed point")
        size = (self.curve.field.p.bit_length() + 7) // 8
        if len(b) != 1 + 2 * size:
            raise ValueError("Bad point length")
        x = int.from_bytes(b[1:1+size], "big")
        y = int.from_bytes(b[1+size:], "big")
        return Point(self.curve, x, y)

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def aka2_build_msg1(self, IDDj: bytes) -> dict:
        if not hasattr(self, "_aka") or self._aka.get("PIDUi") is None:
            raise RuntimeError("AKA1 must be accepted before AKA2")

        PIDUi = self._aka["PIDUi"]

        # r1 scalar + timestamp T1
        n = self.curve.field.n
        r1 = int.from_bytes(os.urandom(32), "big") % n
        if r1 == 0:
            r1 = 1
        T1 = int(time.time()).to_bytes(8, "big")

        # decode PUgss
        PUgss_pt = self._decode_point(self.public.PUgss)

        # U1 = PRUi * PUgss
        U1_pt = self.PRUi * PUgss_pt
        U1 = self._encode_point(U1_pt)

        # U2 = r1 * G
        U2_pt = r1 * self.G
        U2 = self._encode_point(U2_pt)

        # U3 = r1 * PUgss
        U3_pt = r1 * PUgss_pt
        size = (self.curve.field.p.bit_length() + 7) // 8
        U3x = int(U3_pt.x).to_bytes(size, "big")
        U3y = int(U3_pt.y).to_bytes(size, "big")

        # r2 bytes
        r2 = os.urandom(32)
        hr2 = self._h(r2)

        # U4 = h(IDgss||U3x||T1) XOR r2
        h1 = self._h(self.public.IDgss + U3x + T1)
        U4 = self._xor_bytes(h1, r2)

        # TIDUi = PIDUi XOR h(r2)
        TIDUi = self._xor_bytes(PIDUi, hr2[:len(PIDUi)])

        # U5 = IDDj XOR h(TIDUi||IDgss||U3y||T1)
        h2 = self._h(TIDUi + self.public.IDgss + U3y + T1)
        U5 = self._xor_bytes(IDDj, h2[:len(IDDj)])

        # U6 = h(PIDUi||IDgss||U1||T1) XOR h(r2)
        h3 = self._h(PIDUi + self.public.IDgss + U1 + T1)
        U6 = self._xor_bytes(h3, hr2[:len(h3)])

        # U7 = h(PIDUi||IDgss||U1||h(r2)||IDDj||T1)
        U7 = self._h(PIDUi + self.public.IDgss + U1 + hr2 + IDDj + T1)

        self._aka.update({
            "r1": r1,
            "r2": r2,
            "hr2": hr2,
            "U1": U1,
            "U3x": U3x,
            "U3y": U3y,
            "T1": T1,
            "IDDj": IDDj,
        })

        return {
            "U2": U2,
            "U4": U4,
            "U5": U5,
            "U6": U6,
            "U7": U7,
            "TIDUi": TIDUi,
            "T1": T1,
        }

    def aka7_process_msg3(self, msg3: dict, IDDj: bytes, delta_t: int = 60) -> dict:

        if not hasattr(self, "_aka"):
            raise RuntimeError("AKA1/AKA2 state missing")

        PIDUi = self._aka["PIDUi"]
        hr2 = self._aka["hr2"]  # h(r2) from AKA2

        U13 = msg3["U13"]
        U14 = msg3["U14"]
        T3 = msg3["T3"]

        T3_recv = int.from_bytes(T3, "big")
        T3_now = int(time.time())
        if abs(T3_now - T3_recv) > delta_t:
            return {"status": "rejected", "reason": "stale"}

        # ---- U12' ----
        h_val = self._h(IDDj + PIDUi + hr2 + T3)
        U12p = self._xor_bytes(U14, h_val)

        # ---- SKUD ----
        SKUD = self._h(IDDj + PIDUi + U12p + T3)

        # ---- U13' ----
        U13p = self._h(SKUD + hr2 + T3)

        if U13p != U13:
            return {"status": "rejected", "reason": "U13 mismatch"}

        self._aka["SKUD"] = SKUD
        self._aka["T3"] = T3

        return {"status": "accepted", "SKUD": SKUD}