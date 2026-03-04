# gateway.py
from __future__ import annotations
import hashlib
import secrets
import time


class GatewayGW:
    def __init__(self):
        # store what we receive during registration (secure channel)
        self.registration_inbox: list[dict] = []
        self.p = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16
        )
        self.device_db = {}  # ID_n -> {s,x,Tsx,z}
        self.delta_t = 60  # seconds (tune as needed)

    def receive_registration_step_1_2(self, msg: dict) -> None:

        self.registration_inbox.append(msg)

    def _H(self, b: bytes) -> bytes:
        return hashlib.sha256(b).digest()

    def _xor(self, a: bytes, b: bytes) -> bytes:
        if len(a) != len(b):
            raise ValueError("XOR inputs must have same length")
        return bytes(x ^ y for x, y in zip(a, b))

    def _T(self, k: int, x: int, p: int) -> int:
        # Chebyshev-like: T_k(x) = x^k mod p
        return pow(x, k, p)

    def _int_to_fixed_bytes(self, n: int, length: int = 32) -> bytes:
        return n.to_bytes(length, "big", signed=False)
    
    def _kdf64(self, shared_int: int) -> bytes:
        b = str(shared_int).encode("utf-8")
        return self._H(b + b"||0") + self._H(b + b"||1")

    def _kdf32(self, shared_int: int) -> bytes:
        b = str(shared_int).encode("utf-8")
        return self._H(b + b"||k32")
        
    def registration_step_3(self, ID_n: str, msg: dict) -> dict:
        """
        Step 3:
        input from device: (PID, PIN, R, T1) over secure channel
        generate s, x, compute T_s(x), generate z, z' = z XOR PID,
        CK = H(PIN XOR PID) XOR z'
        store (ID_n, s, x, T_s(x), z)
        send {CK, x, T_s(x), T2} to device
        """
        PID = msg["PID"]
        PIN = msg["PIN"]

        # generate large random s (int)
        s = secrets.randbelow(10**12) + 2

        # choose x in [2, p-2]
        x = secrets.randbelow(self.p - 3) + 2

        Tsx = self._T(s, x, self.p)

        # z as 32 bytes
        z = secrets.token_bytes(32)
        z_prime = self._xor(z, PID)

        ck = self._xor(self._H(self._xor(PIN, PID)), z_prime)

        # store in GW memory
        self.device_db[ID_n] = {"s": s, "x": x, "Tsx": Tsx, "z": z}

        # T2 (GW timestamp)
        t2 = self._int_to_fixed_bytes(int(time.time()), 32)

        return {"CK": ck, "x": x, "Tsx": Tsx, "T2": t2}
    
    def mutual_auth_step_2_3_process_login(self, ID_n: str, login_req: dict) -> dict:
        """
        Implements GW Step 2–3:
        verify (T2 - T1) <= ΔT
        k_rs = T_s(T_r(x))
        recover (v' || N) = e XOR K_rs
        compute v'' = H(z XOR T_s(x)) and verify v'' == v'
        N' = H(N) XOR k_rs
        SK_t = H(k_rs || N)
        return {N', T2} and store SK_t
        """
        if ID_n not in self.device_db:
            raise ValueError("Unknown device (not registered)")

        rec = self.device_db[ID_n]
        s = rec["s"]
        x = rec["x"]
        Tsx = rec["Tsx"]
        z = rec["z"]

        AID = login_req["AID"]
        e = login_req["e"]
        Trx = login_req["Trx"]
        T1 = login_req["T1"]

        # Step 2: timestamp check
        T2_int = int(time.time())
        T2 = self._int_to_fixed_bytes(T2_int, 32)

        # decode T1 int from bytes
        T1_int = int.from_bytes(T1, "big", signed=False)
        if (T2_int - T1_int) > self.delta_t:
            return {"ok": False, "error": "timestamp expired", "resp": None, "SK_t": None}

        # k_rs = T_s(T_r(x)) = (T_r(x))^s mod p
        k_rs_int = self._T(s, Trx, self.p)

        # recover (v' || N) = e XOR K_rs(64B)
        key64 = self._kdf64(k_rs_int)
        concat = self._xor(e, key64)  # 64 bytes
        v_prime = concat[:32]
        N = concat[32:]

        # compute v'' = H(z XOR T_s(x))
        Tsx_bytes = self._H(str(Tsx).encode("utf-8"))  # 32B representation
        v_dblprime = self._H(self._xor(z, Tsx_bytes))

        if v_dblprime != v_prime:
            return {"ok": False, "error": "v' mismatch", "resp": None, "SK_t": None}

        # N' = H(N) XOR k_rs  (use 32B key)
        N_prime = self._xor(self._H(N), self._kdf32(k_rs_int))

        # SK_t = H(k_rs || N)
        SK_t = self._H(str(k_rs_int).encode("utf-8") + b"||" + N)

        # store session key (so GW can use it later for transitive auth)
        rec["SK_t"] = SK_t

        resp = {"N_prime": N_prime, "T2": T2}
        return {"ok": True, "error": None, "resp": resp, "SK_t": SK_t}