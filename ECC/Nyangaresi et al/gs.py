import os
import base64
import hashlib
from typing import Optional
import time

from tinyec import registry
from tinyec.ec import Point


class GroundStation:
    def __init__(self, public_params, GIDj: bytes | None = None):
        self.pub = public_params
        self.curve = registry.get_curve("secp256r1")
        self.P = self.curve.g

        # GS identity
        self.GIDj = GIDj or os.urandom(16)

        # Stored after registration
        self.T1: Optional[bytes] = None
        self.T2: Optional[bytes] = None

        # smart-card style stored bundle (paper mentions later fields)
        self.PIDj: Optional[bytes] = None
        self.smart_card: dict = {}

    # ----- helpers (inside entity file) -----
    @staticmethod
    def _b64e(b: bytes) -> str:
        return base64.b64encode(b).decode()

    @staticmethod
    def _b64d(s: str) -> bytes:
        return base64.b64decode(s.encode())

    @staticmethod
    def _h(data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    def _encode_point(self, pt: Point) -> bytes:
        return b"\x04" + int(pt.x).to_bytes(32, "big") + int(pt.y).to_bytes(32, "big")

    def _decode_point(self, b: bytes) -> Point:
        if len(b) != 65 or b[0] != 0x04:
            raise ValueError("Expected 65-byte uncompressed point")
        x = int.from_bytes(b[1:33], "big")
        y = int.from_bytes(b[33:65], "big")
        return Point(self.curve, x, y)

    # ----- Step 1: GS -> TS Reg3 -----
    def create_reg3(self) -> dict:
        return {"GIDj": self._b64e(self.GIDj)}

    def finish_registration(self, reg4: dict) -> bool:
        """
        Verify (paper logic similar to drone):
          P*T2 == h(GIDj||T1)*PTU + T1
        If ok, store T1,T2 and build PIDj (used later).
        """
        T1 = self._b64d(reg4["T1"])
        T2 = self._b64d(reg4["T2"])
        PTU = base64.b64decode(self.pub.PTU_b64.encode())

        T1_pt = self._decode_point(T1)
        PTU_pt = self._decode_point(PTU)

        n = self.curve.field.n
        T2_int = int.from_bytes(T2, "big") % n
        h_int = int.from_bytes(self._h(self.GIDj + T1), "big") % n

        left = T2_int * self.P
        right = (h_int * PTU_pt) + T1_pt

        if left != right:
            return False

        # store
        self.T1 = T1
        self.T2 = T2


        self.PIDj = self._h(self.GIDj + b"PIDj")[:16]

        self.smart_card = {
            "GIDj": self._b64e(self.GIDj),
            "T1": self._b64e(T1),
            "T2": self._b64e(T2),
            "PIDj": self._b64e(self.PIDj),
        }

        return True


    def _modinv_n(self, a: int, n: int) -> int:
        # modular inverse in Z_n
        return pow(a, -1, n)

    def _int_from_hash(self, data: bytes) -> int:
        return int.from_bytes(self._h(data), "big")

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def Gen(self, beta_j: bytes) -> tuple[bytes, bytes]:

        Bk = self._h(beta_j)
        rP = os.urandom(16)
        return (Bk, rP)

    def Rep(self, beta_star: bytes, rP: bytes) -> bytes:
        _ = rP
        return self._h(beta_star)

    def generate_transient_identity_pidj(self) -> bytes:

        if self.T1 is None or self.T2 is None:
            raise RuntimeError("Need successful finish_registration() first (T1/T2 not set)")
        return self._h(self.GIDj + self.T1 + self.T2)[:16]

    def finalize_step5_and_store_smartcard(self, beta_j: bytes) -> None:

        if self.T1 is None or self.T2 is None:
            raise RuntimeError("Need successful finish_registration() first (T1/T2 not set)")

        n = self.curve.field.n

        # Step 4: generate PIDj
        PIDj = self.generate_transient_identity_pidj()
        self.PIDj = PIDj

        # Scalars from hashes
        h_pid = self._int_from_hash(PIDj) % n
        h_gid_t1 = self._int_from_hash(self.GIDj + self.T1) % n
        if h_gid_t1 == 0:
            h_gid_t1 = 1

        inv_h_gid_t1 = self._modinv_n(h_gid_t1, n)

        # G1 scalar
        G1 = (h_pid * inv_h_gid_t1) % n
        if G1 == 0:
            G1 = 1

        # T2 is scalar bytes
        T2_int = int.from_bytes(self.T2, "big") % n

        # T2* scalar
        T2_star_int = (G1 * T2_int) % n
        T2_star = T2_star_int.to_bytes(32, "big")

        # G2 point = G1 * T1
        T1_pt = self._decode_point(self.T1)
        G2_pt = (G1 * T1_pt)
        G2 = self._encode_point(G2_pt)

        # biometric
        Bk, rP = self.Gen(beta_j)

        # G3 = T2* XOR h(Bk)
        hBk = self._h(Bk)
        G3 = self._xor_bytes(T2_star, hBk[:len(T2_star)])

        # Substitute stored params (paper: replace T1,T2 with G2,G3)
        # We keep original T1/T2 for debugging but set active fields:
        self.G2 = G2
        self.G3 = G3
        self.rP = rP

        # Store smart-card bundle exactly as paper lists:
        self.smart_card = {
            "rP": self._b64e(rP),
            "Rep": "Rep(beta*, rP) -> Bk (placeholder)",
            "G2": self._b64e(G2),
            "G3": self._b64e(G3),
            "PIDj": self._b64e(PIDj),
        }

    def process_dreq(self, dreq: dict) -> bool:

        PIDi = self._b64d(dreq["PIDi"])
        D1 = self._b64d(dreq["D1"])
        D2 = self._b64d(dreq["D2"])
        D3 = self._b64d(dreq["D3"])
        PTU = base64.b64decode(self.pub.PTU_b64.encode())

        # ----- SIMULATION NOTE -----
        # In the full protocol SD is recovered via smart card + PUF.
        # For now we reconstruct IDi using stored lookup from TS phase if available.
        if not hasattr(self, "IDi_sim"):
            # fallback: derive pseudo-IDi (for early-phase simulation only)
            IDi = self._h(PIDi)[:len(PIDi)]
        else:
            IDi = self.IDi_sim

        # ----- ECC verification -----
        D2_pt = self._decode_point(D2)
        PTU_pt = self._decode_point(PTU)

        n = self.curve.field.n
        D3_int = int.from_bytes(D3, "big") % n
        h_int = int.from_bytes(self._h(IDi + D1 + D2), "big") % n

        left = D3_int * self.P
        right = (h_int * PTU_pt) + D2_pt

        if left != right:
            return False

        # Store for later steps
        self._auth_ctx = {
            "PIDi": PIDi,
            "IDi": IDi,
            "D1": D1,
            "D2": D2,
            "D3": D3,
        }

        return True

    def _timestamp_bytes(self) -> bytes:
        return int(time.time()).to_bytes(8, "big")


    def create_gres(self, beta_j_star: bytes) -> dict:
        """
        Creates GRes = { G2, G4, G5, G6, ts1 }
        """

        # Need context from earlier steps
        if not hasattr(self, "_auth_ctx"):
            raise RuntimeError("process_dreq must succeed first")
        if not hasattr(self, "smart_card"):
            raise RuntimeError("Smart card data missing")

        #PIDi = self._auth_ctx["PIDi"]
        PIDj = self._b64d(self.smart_card["PIDj"])   # from smart card
        D1 = self._auth_ctx["D1"]

        # Smart card values
        G2 = self._b64d(self.smart_card["G2"])
        G3 = self._b64d(self.smart_card["G3"])
        rP = self._b64d(self.smart_card["rP"])

        # rg1 random scalar
        n = self.curve.field.n
        rg1 = int.from_bytes(os.urandom(32), "big") % n
        if rg1 == 0:
            rg1 = 1

        # timestamp
        ts1 = self._timestamp_bytes()

        # Bk = Rep(beta*, rP)
        Bk = self.Rep(beta_j_star, rP)

        # T2* = G3 XOR h(Bk)
        hBk = self._h(Bk)
        T2_star = self._xor_bytes(G3, hBk[:len(G3)])

        # ----- G4 = P * rg1 -----
        G4_pt = rg1 * self.P
        G4 = self._encode_point(G4_pt)

        # ----- G5 = T2* + rg1 -----
        T2_star_int = int.from_bytes(T2_star, "big") % n
        G5_int = (T2_star_int + rg1) % n
        G5 = G5_int.to_bytes(32, "big")

        # ----- G6 = h(rg1·D1 || ts1) XOR PIDi -----
        D1_pt = self._decode_point(D1)
        shared_pt = rg1 * D1_pt
        shared_bytes = self._encode_point(shared_pt)

        h_val = self._h(shared_bytes + ts1)
        #G6 = self._xor_bytes(h_val[:len(PIDi)], PIDi)
        G6 = self._xor_bytes(h_val[:len(PIDj)], PIDj)

        # Store rg1 if needed later
        self._auth_ctx["rg1"] = rg1
        self._auth_ctx["ts1"] = ts1

        return {
            "G2": self._b64e(G2),
            "G4": self._b64e(G4),
            "G5": self._b64e(G5),
            "G6": self._b64e(G6),
            "ts1": self._b64e(ts1),
        }