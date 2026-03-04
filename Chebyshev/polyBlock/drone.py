# drone.py

import hashlib
import secrets


class Drone:

    def __init__(self, drone_id: str, system_params):
        """
        system_params contains:
        p, x, hash_name
        """
        self.drone_id = drone_id
        self.params = system_params

        # Stored values after registration
        self.RID = None
        self.che = None
        self.r_ts = None

        # Derived values
        self.res = None
        self.PT = None
        self.PID = None

        # local secret used to simulate PUF hardware
        self._puf_secret = secrets.token_bytes(16)

    # ---------------------------
    # Helper functions (local)
    # ---------------------------

    def _H(self, *parts: bytes) -> bytes:
        """One way hash H"""
        h = hashlib.sha256()
        for p in parts:
            h.update(p)
        return h.digest()

    def _T(self, k: int, x: int, p: int) -> int:
        """Chebyshev-like polynomial"""
        return pow(x, k, p)

    def _Fpuf(self, challenge: int) -> int:
        """
        Simulated PUF:
        res_i = F_puf(che_i) = che_i + 1
        """
        return challenge + 1
    
    def _xor(self, a: bytes, b: bytes) -> bytes:
        """XOR two byte arrays"""
        length = max(len(a), len(b))
        a = a.ljust(length, b'\0')
        b = b.ljust(length, b'\0')
        return bytes(x ^ y for x, y in zip(a, b))

        # ---------------------------
    # Drone Registration
    # ---------------------------

    def register(self):

        p = self.params.p
        x = self.params.x

        # Step 1
        self.RID = secrets.token_hex(8)          # real identity
        self.che = secrets.randbelow(10**12)  # random integer challenge

        # Step 1 result
        self.res = self._Fpuf(self.che)

        # Step 2
        self.PT = self._T(self.res, x, p)

        # Step 3
        self.r_ts = secrets.token_bytes(16)

        # Step 4
        self.PID = self._H(
            self.RID.encode(),
            str(self.PT).encode(),
            self.r_ts
        )

        # Step 5
        registration_message = {
            "RID": self.RID,
            "PT": self.PT
        }

        # Step 6 values already stored in object memory

        return registration_message
    
    def create_auth_request(self, PU_Gk: int):

        p = self.params.p
        x = self.params.x

        # Step 1
        self.res = self._Fpuf(self.che)
        self.PT = self._T(self.res, x, p)

        # Step 2
        self.PID = self._H(
            self.RID.encode(),
            str(self.PT).encode(),
            str(self.r_ts).encode()
        )

        # Step 3
        r_next = secrets.randbelow(10**12)

        # Step 4
        exponent = r_next * self.res
        PU_pol = self._T(exponent, x, p)

        # Step 6
        PR_pol = self._T(exponent, PU_Gk, p)

        # Step 7
        h_val = self._H(self.PID, str(PU_pol).encode())
        H_i1 = self._xor(self.RID.encode(), h_val)

        # Step 8
        h_val2 = self._H(self.PID, str(PU_pol).encode(), self.RID.encode())
        H_i2 = self._xor(str(r_next).encode(), h_val2)

        # Step 9
        H_i3 = self._H(
            self.PID,
            str(PU_pol).encode(),
            self.RID.encode(),
            str(r_next).encode(),
            str(PR_pol).encode()
        )

        # Step 10
        request = {
            "PID": self.PID,
            "PU_pol": PU_pol,
            "H_i1": H_i1,
            "H_i2": H_i2,
            "H_i3": H_i3
        }

        return request, r_next, PR_pol
    
    def process_auth_response(self, rep: dict, *, gk_id: str, r_next: int) -> int:
        """
        Implements step 21:
        - compute H'_k1 and verify
        - compute SK_i,k

        Inputs:
        rep: {"PID": bytes, "PU_k_pol": int, "H_k1": bytes}
        gk_id: string label for G_k (must match what GS used)
        r_next: r_i^(ts+1) that drone generated in create_auth_request()

        Returns:
        SK (int) on success; raises ValueError on verification failure.
        """
        PID = rep["PID"]
        PU_k_pol = rep["PU_k_pol"]
        H_k1 = rep["H_k1"]

        # Step 21 (verify H_k1)
        H_k1_prime = self._H(
            gk_id.encode(),
            PID,
            str(r_next).encode(),
            str(PU_k_pol).encode(),
        )

        if H_k1_prime != H_k1:
            raise ValueError("H_k1 verification failed; discarding response")

        # Session key derivation.
        # exp_i must match how we built PU_i^pol in create_auth_request()
        exp_i = r_next * self.res
        SK = self._T(exp_i, PU_k_pol, self.params.p)

        return SK