# user.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Any, Tuple
import hashlib
import secrets
import time

def _h(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()

def _xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor requires equal-length byte strings")
    return bytes(x ^ y for x, y in zip(a, b))

def _int_to_fixed_bytes(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")

def _bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")

def _rep(Bp: bytes, theta: bytes) -> bytes:
    return _h(Bp, theta)

def _point_to_bytes(P) -> bytes:
    xb = int(P.x).to_bytes((int(P.x).bit_length() + 7) // 8 or 1, "big")
    yb = int(P.y).to_bytes((int(P.y).bit_length() + 7) // 8 or 1, "big")
    return b"|".join([xb, yb])


@dataclass
class User:

    public_params: Dict[str, Any]

    IDi: str
    PWi: str
    Bi: bytes

    #  Gen(Bi)
    sigma_i: bytes | None = None
    theta_i: bytes | None = None

    R1: bytes | None = None
    R3: bytes | None = None
    R4: bytes | None = None
    R5: bytes | None = None
    user_db: dict[str, bytes] | None = None

    u: int | None = None
    S1: bytes | None = None
    t1: int | None = None
    SK_US: bytes | None = None

    def __init__(self) -> None:
        self.public_params = {}

        self.IDi = "user-001"
        self.PWi = "pw123456"
        self.Bi = b"fingerprint_template_bytes"
        self.user_db = {}

    def receive_public_params(self, params: Dict[str, Any]) -> None:
        self.public_params = params

    def _gen(self, Bi: bytes) -> Tuple[bytes, bytes]:
        theta = secrets.token_bytes(16)
        sigma = _h(Bi, theta)  # 32 bytes
        return sigma, theta

    def registration_step1_create_msg(self) -> Dict[str, Any]:
        if not self.public_params:
            raise RuntimeError("Public parameters not received yet")

        self.sigma_i, self.theta_i = self._gen(self.Bi)

        curve = self.public_params["g"].curve
        q = curve.field.n
        r = secrets.randbelow(q - 1) + 1

        hpw_sigma = _h(self.PWi.encode("utf-8"), self.sigma_i)  # 32 bytes
        r_bytes = _int_to_fixed_bytes(r, len(hpw_sigma))        # 32 bytes
        R1 = _xor(hpw_sigma, r_bytes)
        self.R1 = R1


        t_RG1 = int(time.time())

        return {
            "IDi": self.IDi,
            "R1": R1,
            "t_RG1": t_RG1,
        }

    def registration_step3_finalize(self, server_attrs: Dict[str, Any]) -> None:

        if self.sigma_i is None:
            raise RuntimeError("sigma_i not set; run registration_step1_create_msg() first")

        R3: bytes = server_attrs["R3"]

        # R4 = R3 ⊕ sigma_i  (both 32 bytes)
        self.R3 = R3
        self.R4 = _xor(R3, self.sigma_i)

        # R5 = h(IDi || PWi || R4)
        self.R5 = _h(self.IDi.encode("utf-8"), self.PWi.encode("utf-8"), self.R4)

        # store {R3, R4, R5} locally
        self.user_db["R3"] = self.R3
        self.user_db["R4"] = self.R4
        self.user_db["R5"] = self.R5

    def login_step1_create_msg(self) -> Dict[str, Any]:


        if self.theta_i is None or self.user_db is None:
            raise RuntimeError("Registration not completed")

        # --- User inputs IDU', PWU', B'U ---
        IDU = self.IDi
        PWU = self.PWi
        BU_prime = self.Bi  # simulated fresh biometric

        # σ'U = Rep(B'U, θU)
        sigma_p = _rep(BU_prime, self.theta_i)

        # R4' = R3 ⊕ σ'U
        R3 = self.user_db["R3"]
        R4_p = _xor(R3, sigma_p)

        # R5' = h(IDU || PWU' || R4')
        R5_p = _h(IDU.encode(), PWU.encode(), R4_p)

        # Verify R5' == stored R5
        if R5_p != self.user_db["R5"]:
            raise ValueError("Login failed: credential verification mismatch")

        # --- Generate u ∈ Zq* ---
        curve = self.public_params["g"].curve
        q = curve.field.n
        u = secrets.randbelow(q - 1) + 1

        # t1 timestamp
        t1 = int(time.time())

        hpw_sigma = _h(PWU.encode(), sigma_p)
 
        R4 = self.user_db["R4"]

        #R1 = _xor(R3, _xor(R4, hpw_sigma))
        R1 = self.R1 

        # S1 = h(IDU || R1 || t1)
        S1 = _h(IDU.encode(), R1, t1.to_bytes(8, "big"))

        self.u = u
        self.S1 = S1
        self.t1 = t1

        # IDU1 = IDU ⊕ (R1 ⊕ t1)
        IDU_bytes = IDU.encode()
        mask = _xor(R1[:len(IDU_bytes)], t1.to_bytes(len(IDU_bytes), "big"))
        IDU1 = _xor(IDU_bytes, mask)

        # u·g (ECC)
        g = self.public_params["g"]
        Ug = u * g

        return {
            "S1": S1,
            "IDU1": IDU1,
            "Ug": Ug,
            "t1": t1,
        }
    
    # user.py  (NEW method)

    def login_step3_process_ma2(self, msg_a2: Dict[str, Any], delta_t: int = 5) -> bytes:

        S2: bytes = msg_a2["S2"]
        IDS1: bytes = msg_a2["IDS1"]
        sg = msg_a2["sg"]          # tinyec Point: s*g
        t3: int = msg_a2["t3"]

        t4 = int(time.time())
        if (t4 - t3) > delta_t:
            raise ValueError("Login Step 3 timestamp check failed")

        R3: bytes = self.user_db["R3"]
        IDU = self.IDi

        # ID_S* = IDS1 ⊕ (R3 ⊕ t3)  (mask to IDS1 length)
        mask_ids = _xor(R3[:len(IDS1)], t3.to_bytes(len(IDS1), "big"))
        IDs_star_bytes = _xor(IDS1, mask_ids)

        # S2* = h(ID_S* || R3 || t3) and verify
        S2_star = _h(IDs_star_bytes, R3, t3.to_bytes(8, "big"))
        if S2_star != S2:
            raise ValueError("Login Step 3 failed: S2 verification failed")

        # ECC terms
        g = self.public_params["g"]
        curve = g.curve
        q = curve.field.n

        # R3.g (same deterministic interpretation as server)
        r3_scalar = (_bytes_to_int(R3) % (q - 1)) + 1
        r3g = r3_scalar * g

        # u.s.g == u*(s*g) == u*sg
        usg = self.u * sg

        # PKS from public params (PKS = x*g)
        PKS = self.public_params["PKS"]

        # SK_US = h(IDU || ID_S* || S1 || S2* || R3.g || u.s.g || PKS || t3)
        SK_US = _h(
            IDU.encode("utf-8"),
            IDs_star_bytes,
            self.S1,
            S2_star,
            _point_to_bytes(r3g),
            _point_to_bytes(usg),
            _point_to_bytes(PKS),
            t3.to_bytes(8, "big"),
        )

        self.SK_US = SK_US
        return SK_US
