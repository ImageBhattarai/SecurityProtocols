# fog_server.py
from __future__ import annotations

import hashlib
import time
import secrets


class FogServerFS:
    def __init__(self, fs_id: str, *, p: int, x: int):
        self.fs_id = fs_id
        self.p = p
        self.x = x
        self.fog_ledger = {} 

        # private/public keys
        self._u: int | None = None
        self.Pk_j: int | None = None

        # received from CS after registration
        self.psd_j: bytes | None = None

    # -------------------------
    # Helpers (entity-local)
    # -------------------------
    def _T(self, n: int, x: int, p: int) -> int:
        # same Chebyshev placeholder: T_n(x) = x^n mod p
        return pow(x % p, n, p)
    
    def _h(self, *parts: bytes) -> bytes:
        h = hashlib.sha256()
        for p in parts:
            h.update(p)
        return h.digest()

    def _xor(self, a: bytes, b: bytes) -> bytes:
        if len(a) != len(b):
            raise ValueError("XOR inputs must have same length")
        return bytes(x ^ y for x, y in zip(a, b))

    def _int_from_hash(self, *parts: bytes) -> int:
        return int.from_bytes(self._h(*parts), "big") % self.p

    def _int32(self, n: int) -> bytes:
        """Map an int to 32 bytes via hash(str(n))."""
        return self._h(str(n).encode("utf-8"))

    def _T(self, n: int, x: int, p: int) -> int:
        return pow(x % p, n, p)

    # -------------------------
    # Protocol: Fog registration
    # -------------------------
    def create_registration_request(self) -> dict:
        self._u = secrets.randbelow(self.p - 2) + 1  # 1..p-1
        self.Pk_j = self._T(self._u, self.x, self.p)

        return {"ID_j": self.fs_id, "Pk_j": self.Pk_j}

    def finalize_registration(self, psd_j: bytes) -> None:
        """Store psd_j returned by CS."""
        self.psd_j = psd_j

    def add_vehicle_record(self, *, psd_i: bytes, Pk_i: int, ID_i: str) -> None:
        key = psd_i.hex()
        self.fog_ledger[key] = {"Pk_i": Pk_i, "ID_i": ID_i}

    def login_step3_process_M1_and_build_M2(self, M1: dict, *, Pub_cs: int, delta_t: int = 60) -> dict:

        if self.psd_j is None or self.Pk_j is None or self._u is None:
            raise RuntimeError("Fog server not registered (missing psd_j / Pk_j / u)")

        psd_i: bytes = M1["psd_i"]
        Ai: int = M1["Ai"]
        VPi: bytes = M1["VPi"]
        b3: bytes = M1["b3"]
        b4: bytes = M1["b4"]
        Ti: int = M1["Ti"]

        # (1) timestamp check
        now = int(time.time())
        if abs(now - Ti) > delta_t:
            raise RuntimeError("Timestamp invalid at FS")

        # (2) read fog ledger by psd_i
        key = psd_i.hex()
        if key not in self.fog_ledger:
            raise RuntimeError("psd_i not found in fog ledger")

        Pk_i = self.fog_ledger[key]["Pk_i"]

        # (3) verify b4*
        b4_star = self._h(
            str(Pk_i).encode(),
            str(Ai).encode(),
            psd_i,
            VPi,
            b3,
            str(Ti).encode()
        )
        if b4_star != b4:
            raise RuntimeError("b4 verification failed at FS")

        # (4) choose beta
        beta = secrets.randbelow(self.p - 2) + 1

        # (5) compute Bj, Bbarj
        Bj = self._T(beta, self.x, self.p)
        Bbarj = self._T(beta, Pub_cs, self.p)

        # L_j = T_{h(psd_i || Pk_i)}(Ai)
        h_psd_pki = self._int_from_hash(psd_i, str(Pk_i).encode())
        Lj = self._T(h_psd_pki, Ai, self.p)

        # K_j = T_{(beta + u)}(x)
        exp = (beta + self._u) % (self.p - 1)  # exponent mod group order-ish
        Kj = self._T(exp, self.x, self.p)

        # K'_j = T_{(beta + u)}(L_j)
        Kj_prime = self._T(exp, Lj, self.p)

        # (6) b5 and PD_j
        b5 = self._h(
            psd_i,
            self.fs_id.encode(),            # ID_j
            str(Ai).encode(),
            str(Bj).encode(),
            str(Bbarj).encode(),
            str(Kj).encode(),
            str(Kj_prime).encode(),
            str(self.Pk_j).encode(),
            self.psd_j
        )

        PD_j = self._xor(self.psd_j, self._int32(Bbarj))  # need 32B ⊕ 32B

        # (7) build M2
        M2 = {
            "psd_i": psd_i,
            "PD_j": PD_j,
            "VPi": VPi,
            "b3": b3,
            "b5": b5,
            "Ai": Ai,
            "Bj": Bj,
            "Kj": Kj,
            "Kj_prime": Kj_prime,
            "Ti": Ti
        }

        # store ephemeral values if needed later
        self._login_state = {
        "beta": beta,
        "Bbarj": Bbarj,
        "Pk_i": Pk_i,
        "Lj": Lj,
        }

        return M2
    
    def login_step5_process_M3_and_build_M4(self, M3: dict, *, delta_t: int = 60) -> dict:

        if not hasattr(self, "_login_state"):
            raise RuntimeError("Missing login state from Step 3")

        beta = self._login_state["beta"]
        Bbarj = self._login_state["Bbarj"]

        # unpack M3
        Lj_prime = M3["Lj_prime"]
        K_hat_j = M3["K_hat_j"]
        theta1 = M3["theta1"]
        theta2 = M3["theta2"]
        C = M3["C"]
        T_cs = M3["T_cs"]

        # timestamp validation
        now = int(time.time())
        if abs(now - T_cs) > delta_t:
            raise RuntimeError("Timestamp invalid at FS")

        # recover values stored earlier
        Lj = self._login_state.get("Lj")
        Pk_i = self._login_state.get("Pk_i")

        if Lj is None or Pk_i is None:
            raise RuntimeError("Missing Lj or Pk_i in fog login state")

        # ------------------------
        # compute SP_fs
        # ------------------------
        exp = (beta + self._u) % (self.p - 1)
        SP_fs = self._T(exp, Lj_prime, self.p)

        Sk_fs = self._h(
            str(SP_fs).encode(),
            str(Pk_i).encode(),
            self.psd_j,
            str(Lj).encode(),
        )

        theta1_star = self._h(
            str(Lj_prime).encode(),
            self.fs_id.encode(),
            Sk_fs,
            str(T_cs).encode(),
        )

        if theta1_star != theta1:
            raise RuntimeError("theta1 verification failed at FS")

        F_j = self._xor(
            self._int32(Pk_i),
            self.psd_j,
        )

        # build M4
        M4 = {
            "K_hat_j": K_hat_j,
            "F_j": F_j,
            "theta2": theta2,
            "C": C,
            "T_cs": T_cs,
        }

        # store session key
        self._session_state = {"Sk_fs": Sk_fs}

        return M4