# device.py
from __future__ import annotations

import hashlib
import secrets
import time


class DeviceDn:
    def __init__(self, device_name: str, ID_n: str, PW_n: str):
        self.SK_t = None
        self.device_name = device_name
        self.ID_n = ID_n
        self.PW_n = PW_n
        self.v = None
        self.x_persist = None
        self.Tsx_persist = None
        self.p = None

        # stored for later phases
        self.R: bytes | None = None
        self.T1: bytes | None = None
        self.PID: bytes | None = None
        self.PIN: bytes | None = None

    # -----------------------
    # Helpers (entity-local)
    # -----------------------
    def set_params(self, *, p: int, delta_t: int = 60):
        self.p = p
        self.delta_t = delta_t

    def _H(self, s: str) -> bytes:
        """Hash a string into 32 bytes (stable)."""
        return hashlib.sha256(s.encode("utf-8")).digest()

    def _H_bytes(self, b: bytes) -> bytes:
        return hashlib.sha256(b).digest()

    def _xor(self, a: bytes, b: bytes) -> bytes:
        """XOR two byte arrays of equal length."""
        if len(a) != len(b):
            raise ValueError("XOR inputs must have same length")
        return bytes(x ^ y for x, y in zip(a, b))

    def _int_to_fixed_bytes(self, n: int, length: int = 32) -> bytes:
        """Encode integer as fixed-length bytes."""
        return n.to_bytes(length, "big", signed=False)
    
    def _H_bytes(self, b: bytes) -> bytes:
        return hashlib.sha256(b).digest()

    def _H_str32(self, s: str) -> bytes:
        return hashlib.sha256(s.encode("utf-8")).digest()

    def _kdf64(self, shared_int: int) -> bytes:
        """
        Expand a shared int into 64 bytes so we can XOR with (v' || N).
        """
        b = str(shared_int).encode("utf-8")
        return self._H_bytes(b + b"||0") + self._H_bytes(b + b"||1")

    def _kdf32(self, shared_int: int) -> bytes:
        b = str(shared_int).encode("utf-8")
        return self._H_bytes(b + b"||k32")

    # -----------------------
    # Registration Step 1–2
    # -----------------------
    def registration_step_1_2(self) -> dict:
        """
        Step 1: device has ID_n, PW_n; generates large random R and fresh request.
        Step 2: PID = ID_n XOR R, PIN = PW_n XOR T1; send (PID,PIN,R,T1) securely.
        """
        # Step 1: generate large random number R and timestamp T1
        self.R = secrets.token_bytes(32)  # "large random number R"
        t1_int = int(time.time())
        self.T1 = self._int_to_fixed_bytes(t1_int, 32)

        # Step 2: compute PID, PIN
        id_bytes = self._H(self.ID_n)      # fixed 32B representation of ID_n
        pw_bytes = self._H(self.PW_n)      # fixed 32B representation of PW_n

        self.PID = self._xor(id_bytes, self.R)
        self.PIN = self._xor(pw_bytes, self.T1)

        # Message sent to GW over secure channel
        return {
            "PID": self.PID,
            "PIN": self.PIN,
            "R": self.R,
            "T1": self.T1,
        }
    
    def registration_step_4(self, gw_msg: dict) -> None:
        """
        Step 4:
        receive {CK, x, T_s(x), T2}
        compute z = CK XOR H(PIN XOR PID) XOR PID
        compute v = z XOR H(ID_n || PW_n)
        store (v, x, T_s(x)) in persistent memory
        """
        CK = gw_msg["CK"]
        x = gw_msg["x"]
        Tsx = gw_msg["Tsx"]

        # z = CK XOR H(PIN XOR PID) XOR PID
        h_val = self._H_bytes(self._xor(self.PIN, self.PID))
        z = self._xor(self._xor(CK, h_val), self.PID)

        # v = z XOR H(ID_n || PW_n)
        idpw = (self.ID_n + "||" + self.PW_n).encode("utf-8")
        v = self._xor(z, self._H_bytes(idpw))

        # persist
        self.v = v
        self.x_persist = x
        self.Tsx_persist = Tsx


    def mutual_auth_step_1_create_login(self) -> dict:
        """
        Mutual Auth Step 1 (Device side):
        r >= 2
        T_r(x)
        K_rs = T_r(T_s(x))
        z = v XOR H(ID_n || PW_n)
        v' = H(z XOR T_s(x))
        e = (v' || N) XOR K_rs
        AID = ID_n XOR H(T1)
        send {AID, e, T_r(x), T1}
        """
        if self.v is None or self.x_persist is None or self.Tsx_persist is None:
            raise RuntimeError("Device not registered; missing (v, x, T_s(x))")

        # r >= 2
        r = secrets.randbelow(10**12) + 2

        # T_r(x)
        if self.p is None:
            raise RuntimeError("Device missing p; call dn.set_params(p=gw.p) first")

        Trx = pow(self.x_persist, r, self.p)
        Krs_int = pow(self.Tsx_persist, r, self.p)

        # z = v XOR H(ID_n || PW_n)
        idpw = (self.ID_n + "||" + self.PW_n).encode("utf-8")
        z = self._xor(self.v, self._H_bytes(idpw))

        # v' = H(z XOR T_s(x))
        Tsx_bytes = self._H_bytes(str(self.Tsx_persist).encode("utf-8"))  # 32B representation
        v_prime = self._H_bytes(self._xor(z, Tsx_bytes))

        # N is fresh nonce (32 bytes)
        N = secrets.token_bytes(32)

        # e = (v' || N) XOR K_rs
        concat = v_prime + N  # 64 bytes
        Krs_key = self._kdf64(Krs_int)  # 64 bytes
        e = self._xor(concat, Krs_key)

        # AID = ID_n XOR H(T1)
        # Use 32B ID representation:
        id32 = self._H_str32(self.ID_n)
        HT1 = self._H_bytes(self.T1)  # T1 already stored from Step 1–2 registration
        AID = self._xor(id32, HT1)

        # store ephemeral values needed later (GW reply verification + SK)
        self._ma_r = r
        self._ma_Krs_int = Krs_int
        self._ma_N = N
        self._ma_v_prime = v_prime

        return {"AID": AID, "e": e, "Trx": Trx, "T1": self.T1}
    
    def mutual_auth_step_4_process_gateway_reply(self, gw_resp: dict, *, delta_t: int = 60) -> bytes:
        """
        Step 4:
        - verify (T3 - T2) <= ΔT
        - compute N'' = H(N) and verify gateway using N'
        - compute SK_t = H(K_rs || N)

        gw_resp = { N_prime, T2 }
        Returns SK_t (bytes, 32B) on success.
        """
        if not hasattr(self, "_ma_N") or not hasattr(self, "_ma_Krs_int"):
            raise RuntimeError("Missing mutual-auth ephemeral state (run step 1 first)")

        N_prime = gw_resp["N_prime"]
        T2 = gw_resp["T2"]

        # freshness check
        T2_int = int.from_bytes(T2, "big", signed=False)
        T3_int = int(time.time())
        if (T3_int - T2_int) > delta_t:
            raise ValueError("timestamp expired (T3 - T2 > ΔT)")

        # verify gateway:
        # GW sent N' = H(N) XOR kdf32(k_rs)
        # so device recovers H(N) by XORing again with same key
        HN_recovered = self._xor(N_prime, self._kdf32(self._ma_Krs_int))
        HN_local = self._H_bytes(self._ma_N)

        if HN_recovered != HN_local:
            raise ValueError("Gateway verification failed (N'' != N')")

        # compute session key SK_t = H(K_rs || N)
        SK_t = self._H_bytes(str(self._ma_Krs_int).encode("utf-8") + b"||" + self._ma_N)

        # store it for transitive auth phase
        self.SK_t = SK_t
        return SK_t