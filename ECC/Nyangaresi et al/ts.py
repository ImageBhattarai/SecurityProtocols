# ts.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Any
import os
import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class PublicParams:
    curve: str
    base_point: str      
    group_order_bits: int 
    PTU_b64: str 

    hash_alg: str          
    enc_scheme: str 


class TrustedServer:

    def __init__(self, curve: ec.EllipticCurve | None = None):
        self._curve = curve or ec.SECP256R1()

        # PTV: TS secret key (ECC private key)
        self._ptv_priv: ec.EllipticCurvePrivateKey = ec.generate_private_key(self._curve)

        # PTU: TS public key (ECC point)
        self._ptu_pub: ec.EllipticCurvePublicKey = self._ptv_priv.public_key()

        self._enc_scheme = "AES-256-GCM"
        self._hash_alg = "SHA-256"
        self._drone_registry = {}  # IDi → stored info
    
    _SECP256R1_ORDER = int(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
    )

    @staticmethod
    def _h(data: bytes) -> bytes:
        return hashlib.sha256(data).digest()

    @staticmethod
    def _b64e(raw: bytes) -> str:
        return base64.b64encode(raw).decode("utf-8")

    @staticmethod
    def _b64d(txt: str) -> bytes:
        return base64.b64decode(txt.encode("utf-8"))

    @staticmethod
    def En(key: bytes, plaintext: bytes, aad: bytes = b"") -> Dict[str, str]:

        if len(key) not in (16, 24, 32):
            raise ValueError("AESGCM key must be 16/24/32 bytes")

        nonce = os.urandom(12)  # recommended size for GCM
        aesgcm = AESGCM(key)
        ct = aesgcm.encrypt(nonce, plaintext, aad)

        return {"nonce": TrustedServer._b64e(nonce), "ct": TrustedServer._b64e(ct)}

    @staticmethod
    def Dn(key: bytes, payload: Dict[str, str], aad: bytes = b"") -> bytes:
        """
        Symmetric decryption Dn(.) using AES-GCM.
        """
        if len(key) not in (16, 24, 32):
            raise ValueError("AESGCM key must be 16/24/32 bytes")

        nonce = TrustedServer._b64d(payload["nonce"])
        ct = TrustedServer._b64d(payload["ct"])
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ct, aad)

    # -------------------------
    # System setup outputs
    # -------------------------
    def publish_parameters(self) -> PublicParams:
        # Public key point (X9.62 uncompressed)
        pub_numbers = self._ptu_pub.public_numbers()
        x = pub_numbers.x.to_bytes((pub_numbers.curve.key_size + 7) // 8, "big")
        y = pub_numbers.y.to_bytes((pub_numbers.curve.key_size + 7) // 8, "big")
        uncompressed = b"\x04" + x + y

        curve_name = type(self._curve).__name__  # e.g. "SECP256R1"

        params = PublicParams(
            curve=curve_name,
            base_point=f"{curve_name}.generator(P)",
            group_order_bits=self._curve.key_size,
            PTU_b64=self._b64e(uncompressed),
            hash_alg=self._hash_alg,
            enc_scheme=self._enc_scheme,
        )
        return params

    @staticmethod
    def _b64d(txt: str) -> bytes:
        return base64.b64decode(txt.encode())
    
    def _point_bytes_uncompressed(self, pub: ec.EllipticCurvePublicKey) -> bytes:
        nums = pub.public_numbers()
        size = (pub.curve.key_size + 7) // 8
        x = nums.x.to_bytes(size, "big")
        y = nums.y.to_bytes(size, "big")
        return b"\x04" + x + y

    # ---------- Step 2 ----------

    def process_reg1(self, reg1: dict) -> dict:

        IDi = self._b64d(reg1["IDi"])
        PIDi = self._b64d(reg1["PIDi"])
        D1 = self._b64d(reg1["D1"])

        # repo check
        if not hasattr(self, "_drone_lookup"):
            self._drone_lookup = {}  # PIDi -> IDi
        if not hasattr(self, "_drone_ids"):
            self._drone_ids = set()

        if IDi in self._drone_ids:
            return {"status": "rejected", "reason": "ID already exists"}

        # --- choose rd1 (scalar)
        n = self._SECP256R1_ORDER
        rd1_int = int.from_bytes(os.urandom(32), "big") % n
        if rd1_int == 0:
            rd1_int = 1

        # --- D2 = P * rd1
        d2_priv = ec.derive_private_key(rd1_int, self._curve)
        d2_pub = d2_priv.public_key()
        D2 = self._point_bytes_uncompressed(d2_pub)

        h_bytes = self._h(IDi + D1 + D2)
        h_int = int.from_bytes(h_bytes, "big") % n

        # --- PTV scalar (TS secret)
        ptv_int = self._ptv_priv.private_numbers().private_value  # scalar

        # --- D3 scalar = h*PTV + rd1 (mod n)
        D3_int = (h_int * ptv_int + rd1_int) % n
        D3 = D3_int.to_bytes(32, "big")  # scalar encoded as 32 bytes

        # store lookup table entry {PIDi, IDi}
        self._drone_lookup[PIDi] = IDi
        self._drone_ids.add(IDi)

        # return Reg2={D2, D3}
        return {
            "status": "accepted",
            "Reg2": {
                "D2": self._b64e(D2),
                "D3": self._b64e(D3),
            }
        }
    
    # Ground stattion registration
    def _ensure_gs_tables(self):
        # lookup: GIDj -> T3 (bytes)
        if not hasattr(self, "_gs_lookup"):
            self._gs_lookup = {}
        if not hasattr(self, "_gs_ids"):
            self._gs_ids = set()

    @staticmethod
    def _modinv_n(a: int, n: int) -> int:

        return pow(a, -1, n)

    def process_reg3(self, reg3: dict) -> dict:

        self._ensure_gs_tables()

        GIDj = self._b64d(reg3["GIDj"])

        # uniqueness check
        if GIDj in self._gs_ids:
            return {"status": "rejected", "reason": "GID already exists"}

        # curve order n (reuse your TS order constant)
        n = self._SECP256R1_ORDER

        # rt1 scalar
        import os
        rt1_int = int.from_bytes(os.urandom(32), "big") % n
        if rt1_int == 0:
            rt1_int = 1

        # T1 = P * rt1 (point bytes)
        from cryptography.hazmat.primitives.asymmetric import ec
        t1_priv = ec.derive_private_key(rt1_int, self._curve)
        t1_pub = t1_priv.public_key()
        T1 = self._point_bytes_uncompressed(t1_pub)

        # h(GIDj || T1) scalar
        h1_int = int.from_bytes(self._h(GIDj + T1), "big") % n

        # PTV scalar
        ptv_int = self._ptv_priv.private_numbers().private_value

        # T2 scalar = h1*PTV + rt1 (mod n)
        T2_int = (h1_int * ptv_int + rt1_int) % n
        T2 = T2_int.to_bytes(32, "big")

        # T3 = h(GIDj)^(-1) * T1
        h_gid_int = int.from_bytes(self._h(GIDj), "big") % n
        if h_gid_int == 0:
            h_gid_int = 1
        inv_h_gid = self._modinv_n(h_gid_int, n)

        # scalar-multiply point T1 by inv_h_gid:
        t3_scalar = (rt1_int * inv_h_gid) % n
        t3_priv = ec.derive_private_key(t3_scalar, self._curve)
        t3_pub = t3_priv.public_key()
        T3 = self._point_bytes_uncompressed(t3_pub)

        # store {GIDj, T3}
        self._gs_lookup[GIDj] = T3
        self._gs_ids.add(GIDj)

        # return Reg4 = {T1, T2}
        return {
            "status": "accepted",
            "Reg4": {
                "T1": self._b64e(T1),
                "T2": self._b64e(T2),
            }
        }
