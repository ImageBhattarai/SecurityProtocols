# cloud_server.py
from __future__ import annotations

import time
import hashlib
import secrets
from dataclasses import dataclass


@dataclass(frozen=True)
class PublicParams:
    p: int
    x: int
    Pub_cs: int
    hash_name: str = "sha256"


class CloudServerCS:

    def __init__(self, cs_id: str = "CSk"):
        self.cs_id = cs_id
        self._s: int | None = None     # private key s
        self.params: PublicParams | None = None
        self.global_ledger = {}  # ID_j -> {"psd_j": bytes, "Pk_j": int}
        self.vehicle_ledger = {}  # ID_i -> {"psd_i":bytes, "Pk_i":int, "D_i":int, "S0":bytes}
        self.fog_by_psd = {}      # psd_j.hex() -> {"ID_j": str, "Pk_j": int}
        self.vehicle_by_psd = {}  

    # -------------------------
    # Helpers (entity-local)
    # -------------------------
    def _h(self, *parts: bytes) -> bytes:
        """Collision-resistant hash h(): {0,1}* -> {0,1}^l (use SHA-256)."""
        h = hashlib.sha256()
        for p in parts:
            h.update(p)
        return h.digest()

    def _T(self, n: int, x: int, p: int) -> int:

        if n <= 0:
            raise ValueError("n must be positive (in Z*_p)")
        return pow(x % p, n, p)

    # -------------------------
    # Protocol: System Init
    # -------------------------
    def system_init(self, *, p: int | None = None, x: int | None = None) -> PublicParams:
        # Step 1: choose large prime p and seed x
        if p is None:
            # 256-bit prime (secp256k1)
            p = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
        if x is None:
            x = secrets.randbelow(p - 3) + 2  # 2..p-2

        # Step 2: choose secret s in Z*_p and compute Pub_cs = T_s(x) mod p
        self._s = secrets.randbelow(p - 2) + 1  # 1..p-1 (non-zero mod p)
        Pub_cs = self._T(self._s, x, p)

        # Step 3/4: pick hash (sha256) and publish params
        self.params = PublicParams(p=p, x=x, Pub_cs=Pub_cs, hash_name="sha256")
        return self.params
    
    def _xor(self, a: bytes, b: bytes) -> bytes:
        if len(a) != len(b):
            raise ValueError("XOR inputs must have same length")
        return bytes(x ^ y for x, y in zip(a, b))

    def _int_from_hash(self, *parts: bytes) -> int:
        return int.from_bytes(self._h(*parts), "big") % self.params.p

    def _int32(self, n: int) -> bytes:
        return self._h(str(n).encode("utf-8"))

    # Convenience: public view (no private key leakage)
    def get_public_params(self) -> PublicParams:
        if self.params is None:
            raise RuntimeError("CS not initialized")
        return self.params

    # Private key internal use (future phases)
    def _get_private_s(self) -> int:
        if self._s is None:
            raise RuntimeError("CS not initialized")
        return self._s
    
    def register_fog_server(self, req: dict) -> bytes:
        if self.params is None:
            raise RuntimeError("CS not initialized")

        ID_j = req["ID_j"]
        Pk_j = req["Pk_j"]

        s = self._get_private_s()
        psd_j = self._h(ID_j.encode("utf-8"), str(s).encode("utf-8"))
        self.fog_by_psd[psd_j.hex()] = {"ID_j": ID_j, "Pk_j": Pk_j}

        self.global_ledger[ID_j] = {"psd_j": psd_j, "Pk_j": Pk_j}

        return psd_j
    
    def register_vehicle(self, req: dict) -> dict:

        if self.params is None:
            raise RuntimeError("CS not initialized")

        ID_i = req["ID_i"]
        Pk_i = req["Pk_i"]

        p = self.params.p
        x = self.params.x
        s = self._get_private_s()

        d_i = secrets.randbelow(p - 2) + 1
        D_i = self._T(d_i, x, p)

        psd_i = self._h(ID_i.encode("utf-8"), str(d_i).encode("utf-8"))

        S0 = self._h(
            ID_i.encode("utf-8"),
            str(s).encode("utf-8"),
            str(D_i).encode("utf-8"),
            psd_i,
        )

        self.vehicle_by_psd[psd_i.hex()] = {"ID_i": ID_i, "Pk_i": Pk_i, "D_i": D_i, "S0": S0}


        # store in "global blockchain"
        self.vehicle_ledger[ID_i] = {"psd_i": psd_i, "Pk_i": Pk_i, "D_i": D_i, "S0": S0}

        # send back to vehicle
        return {"psd_i": psd_i, "S0": S0, "D_i": D_i}
    
    def login_step4_process_M2_and_build_M3(self, M2: dict, *, delta_t: int = 60) -> dict:

        if self.params is None:
            raise RuntimeError("CS not initialized")

        p = self.params.p
        x = self.params.x
        s = self._get_private_s()

        # unpack M2
        psd_i: bytes = M2["psd_i"]
        PD_j: bytes = M2["PD_j"]
        VPi: bytes = M2["VPi"]
        b3: bytes = M2["b3"]
        b5: bytes = M2["b5"]
        Ai: int = M2["Ai"]
        Bj: int = M2["Bj"]
        Kj: int = M2["Kj"]
        Kj_prime: int = M2["Kj_prime"]
        Ti: int = M2["Ti"]

        # timestamp check |T'i - Ti| <= ΔT
        now = int(time.time())
        if abs(now - Ti) > delta_t:
            raise RuntimeError("Timestamp invalid at CS")

        # compute Bbar_j = T_s(Bj)
        Bbar_j = self._T(s, Bj, p)

        # recover psd_j = PD_j XOR Bbar_j (need bytes XOR bytes)
        psd_j = self._xor(PD_j, self._int32(Bbar_j))

        # lookup fog record by psd_j
        fog_rec = self.fog_by_psd.get(psd_j.hex())
        if not fog_rec:
            raise RuntimeError("Fog psd_j not found in global ledger")

        ID_j = fog_rec["ID_j"]
        Pk_j = fog_rec["Pk_j"]

        # lookup vehicle record by psd_i
        veh_rec = self.vehicle_by_psd.get(psd_i.hex())
        if not veh_rec:
            raise RuntimeError("Vehicle psd_i not found in global ledger")

        ID_i = veh_rec["ID_i"]
        Pk_i = veh_rec["Pk_i"]
        D_i = veh_rec["D_i"]
        S0 = veh_rec["S0"]  # bytes (32)

        # (a) verify b5
        b5_star = self._h(
            psd_i,
            ID_j.encode(),
            str(Ai).encode(),
            str(Bj).encode(),
            str(Bbar_j).encode(),
            str(Kj).encode(),
            str(Kj_prime).encode(),
            str(Pk_j).encode(),
            psd_j,
        )
        if b5_star != b5:
            raise RuntimeError("b5 verification failed at CS")

        # compute b2 = T_s(Ai), b1 = T_S0(x)
        b2 = self._T(s, Ai, p)

        # interpret S0 as exponent
        S0_exp = int.from_bytes(S0, "big") % (p - 1)
        b1 = self._T(S0_exp, x, p)

        # verify b3*
        b3_star = self._h(
            ID_i.encode(),
            psd_i,
            VPi,
            str(b1).encode(),
            str(b2).encode(),
            str(Pk_i).encode(),
            str(Ti).encode(),
        )
        if b3_star != b3:
            raise RuntimeError("b3 verification failed at CS")

        # (b) extract Si = VPi XOR h(b2 || Pk_i || Ti)
        Si = self._xor(
            VPi,
            self._h(str(b2).encode(), str(Pk_i).encode(), str(Ti).encode()),
        )

        # compute Ri = T_s(Pk_i)
        Ri = self._T(s, Pk_i, p)

        # compute S_i* = h(b1 || ID_i || Ri || D_i)
        #Si_star = self._h(str(b1).encode(), ID_i.encode(), str(Ri).encode(), str(D_i).encode())

        D_bytes = self._h(str(D_i).encode())   # match vehicle’s stored representation
        Si_star = self._h(str(b1).encode(), ID_i.encode(), str(Ri).encode(), D_bytes)

        if Si_star != Si:
            raise RuntimeError("Vehicle validation failed at CS (S_i mismatch)")

        # (c) choose gamma and compute response/key materials
        gamma = secrets.randbelow(p - 2) + 1

        C = self._T(gamma, x, p)

        exp_gs = (gamma + s) % (p - 1)

        SP_cs = self._T(exp_gs, Kj_prime, p)          # T_(γ+s)(K'_j)
        Lj = self._T(self._int_from_hash(psd_i, str(Pk_i).encode()), Ai, p)  # T_h(psd_i||Pk_i)(Ai)
        K_hat_j = self._T(exp_gs, Kj, p)              # T_(γ+s)(K_j)
        Lj_prime = self._T(exp_gs, Lj, p)             # T_(γ+s)(L_j)

        Sk_cs = self._h(str(SP_cs).encode(), str(Pk_i).encode(), psd_j, str(Lj).encode())

        SP_cv = self._T(gamma, Ai, p)                 # T_γ(Ai)
        #Sk_cv = self._h(str(SP_cv).encode(), ID_i.encode(), str(D_i).encode(), S0)
        D_bytes = self._h(str(D_i).encode("utf-8"))  # must match vehicle’s D_bytes convention
        Sk_cv = self._h(str(SP_cv).encode(), ID_i.encode(), D_bytes, S0)

        T_cs = int(time.time())

        theta1 = self._h(str(Lj_prime).encode(), ID_j.encode(), Sk_cs, str(T_cs).encode())
        theta2 = self._h(
            str(Pk_i).encode(),
            str(K_hat_j).encode(),
            S0,
            psd_j,
            Sk_cs,
            Sk_cv,
            str(T_cs).encode(),
        )

        M3 = {
            "Lj_prime": Lj_prime,
            "K_hat_j": K_hat_j,
            "theta1": theta1,
            "theta2": theta2,
            "C": C,
            "T_cs": T_cs,
        }

        # store session keys for later steps (optional)
        self._session_state = {"Sk_cs": Sk_cs, "Sk_cv": Sk_cv, "ID_i": ID_i, "ID_j": ID_j}

        return M3