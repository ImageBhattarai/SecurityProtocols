# vehicle.py
from __future__ import annotations
import time
import secrets
import hashlib


class VehicleVi:
    def __init__(self, vehicle_id: str, *, p: int, x: int):
        self.vehicle_id = vehicle_id
        self.p = p
        self.x = x
        self.S1 = None
        self.S2 = None
        self.SV_i = None
        self.tau_i = None

        # private/public key
        self._t: int | None = None
        self.Pk_i: int | None = None

        # returned by CS after registration
        self.psd_i: bytes | None = None
        self.S0: bytes | None = None
        self.D_i: int | None = None

    # -------------------------
    # Helpers (entity-local)
    # -------------------------
    def _T(self, n: int, x: int, p: int) -> int:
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

    def _int32(self, n: int) -> bytes:
        """Represent an int as 32 bytes via hashing its string form."""
        return self._h(str(n).encode("utf-8"))

    # -------------------------
    # Protocol: Vehicle registration
    # -------------------------
    def create_registration_request(self) -> dict:
        self._t = secrets.randbelow(self.p - 2) + 1  # 1..p-1
        self.Pk_i = self._T(self._t, self.x, self.p)
        return {"ID_i": self.vehicle_id, "Pk_i": self.Pk_i}

    def finalize_registration(self, payload: dict) -> None:
        self.psd_i = payload["psd_i"]
        self.S0 = payload["S0"]
        self.D_i = payload["D_i"]

    def driver_biometric_registration(self, bio_input: str) -> None:

        if self.psd_i is None or self.S0 is None or self.D_i is None:
            raise RuntimeError("Vehicle not registered with CS; missing {psd_i, S0, D_i}")

        # GEN(Bio_i) stub
        sigma_i = self._h(bio_input.encode("utf-8"))   # 32B
        tau_i = secrets.token_bytes(16)                # helper data (stored)

        SV_i = self._h(self.psd_i, self.vehicle_id.encode("utf-8"), sigma_i)

        h_svsigma = self._h(SV_i, sigma_i)

        S1 = self._xor(self.S0, h_svsigma)

        D_bytes = self._int32(self.D_i)
        S2 = self._xor(D_bytes, h_svsigma)

        # persist updated values
        self.SV_i = SV_i
        self.S1 = S1
        self.S2 = S2
        self.tau_i = tau_i

    def publish_to_fog_ledger(self, fog_server) -> None:

        if self.psd_i is None or self.Pk_i is None:
            raise RuntimeError("Missing psd_i or Pk_i")

        fog_server.add_vehicle_record(psd_i=self.psd_i, Pk_i=self.Pk_i, ID_i=self.vehicle_id)


    def login_step1_create_M1(self, bio_input: str, Pub_cs: int):
        sigma_i = self._h(bio_input.encode())

        # Verify biometrics
        SV_check = self._h(self.psd_i, self.vehicle_id.encode(), sigma_i)

        if SV_check != self.SV_i:
            raise RuntimeError("Biometric verification failed")

        h_svsigma = self._h(self.SV_i, sigma_i)

        S0 = self._xor(self.S1, h_svsigma)
        D_bytes = self._xor(self.S2, h_svsigma)

        #D_i = int.from_bytes(D_bytes, "big")
        D_bytes = self._xor(self.S2, h_svsigma)

        r = secrets.randbelow(self.p - 2) + 1

        alpha = int.from_bytes(self._h(str(r).encode(), S0), "big") % self.p

        Ai = self._T(alpha, self.x, self.p)

        #b1 = self._T(int.from_bytes(S0, "big"), self.x, self.p)

        S0_exp = int.from_bytes(S0, "big") % (self.p - 1)
        b1 = self._T(S0_exp, self.x, self.p)

        Ri = self._T(self._t, Pub_cs, self.p)

        b2 = self._T(alpha, Pub_cs, self.p)

        Ti = int(time.time())

        
        Si = self._h(
            str(b1).encode(),
            self.vehicle_id.encode(),
            str(Ri).encode(),
            D_bytes
        )


        VPi = self._xor(
            Si,
            self._h(
                str(b2).encode(),
                str(self.Pk_i).encode(),
                str(Ti).encode()
            )
        )

        b3 = self._h(
            self.vehicle_id.encode(),
            self.psd_i,
            VPi,
            str(b1).encode(),
            str(b2).encode(),
            str(self.Pk_i).encode(),
            str(Ti).encode()
        )

        b4 = self._h(
            str(self.Pk_i).encode(),
            str(Ai).encode(),
            self.psd_i,
            VPi,
            b3,
            str(Ti).encode()
        )

        M1 = {
            "psd_i": self.psd_i,
            "Ai": Ai,
            "VPi": VPi,
            "b3": b3,
            "b4": b4,
            "Ti": Ti
        }

        # store values needed later
        self._login_state = {
            "r": r,
            "S0": S0,
            "D_bytes": D_bytes,
            "Ri": Ri,
            "Ai": Ai
        }



        return M1
    
    def login_step6_process_M4(self, M4: dict, *, delta_t: int = 60):

        if not hasattr(self, "_login_state"):
            raise RuntimeError("Vehicle login state missing")

        r = self._login_state["r"]
        S0 = self._login_state["S0"]
        #D_i = self._login_state["D_i"]
        D_bytes = self._login_state["D_bytes"]
        Ri = self._login_state["Ri"]

        Ai = self._login_state["Ai"]
        
        # unpack M4
        K_hat_j = M4["K_hat_j"]
        F_j = M4["F_j"]
        theta2 = M4["theta2"]
        C = M4["C"]
        T_cs = M4["T_cs"]

        # timestamp check
        now = int(time.time())
        if abs(now - T_cs) > delta_t:
            raise RuntimeError("Timestamp invalid at Vehicle")

        # recover psd_j
        psd_j = self._xor(self._int32(self.Pk_i), F_j)

        # compute alpha again
        alpha = int.from_bytes(self._h(str(r).encode(), S0), "big") % self.p

        # recover L_j exponent
        #h_psd_pki = int.from_bytes(self._h(self.psd_i, str(self.Pk_i).encode()), "big") % self.p
        h_psd_pki = int.from_bytes(self._h(self.psd_i, str(self.Pk_i).encode()), "big") % (self.p - 1)
        Lj = self._T(h_psd_pki, Ai, self.p)

        # compute SP_v
        exp = (h_psd_pki * alpha) % (self.p - 1)
        SP_v = self._T(exp, K_hat_j, self.p)

        # compute SP_vc
        SP_vc = self._T(alpha, C, self.p)

        # compute session keys
        Sk_v = self._h(
            str(SP_v).encode(),
            str(self.Pk_i).encode(),
            psd_j,
            str(Lj).encode(),
        )

        Sk_vc = self._h(str(SP_vc).encode(), self.vehicle_id.encode(), D_bytes, S0)

        # verify theta2
        theta2_star = self._h(
            str(self.Pk_i).encode(),
            str(K_hat_j).encode(),
            S0,
            psd_j,
            Sk_v,
            Sk_vc,
            str(T_cs).encode()
        )

        if theta2_star != theta2:
            raise RuntimeError("theta2 verification failed at Vehicle")

        # success
        self._session_state = {
            "Sk_v": Sk_v,
            "Sk_vc": Sk_vc
        }

        return self._session_state