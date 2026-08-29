# gss.py

import secrets
import hashlib


class GSS:
    def __init__(self, IDA: str, public_params):
        self.IDA = IDA

        self.q = public_params["q"]
        self.z = public_params["z"]

        self.chebyshev = lambda n, x: pow(x, n, self.q)

        self.skA = None
        self.PKA = None


    def _hash_to_int(self, data: str) -> int:
        import hashlib
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q


    def _hash_to_key(self, data: str) -> bytes:
        import hashlib
        return hashlib.sha256(data.encode()).digest()


    def _xor_encrypt(self, data: bytes, key: bytes) -> bytes:
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    
    def _hmac_with_key(self, key: bytes, data: str) -> bytes:
        import hashlib
        return hashlib.pbkdf2_hmac("sha256", data.encode(), key, 1)


    def _xor_decrypt(self, data: bytes, key: bytes) -> bytes:
        return self._xor_encrypt(data, key)

    def generate_keys(self):
        self.skA = secrets.randbelow(self.q - 1) + 1
        self.PKA = self.chebyshev(self.skA, self.z)

    def create_registration_request(self):
        if self.PKA is None:
            raise ValueError("Call generate_keys() first")

        return {
            "IDA": self.IDA,
            "PKA": self.PKA
        }
    
    def receive_kgc_response(self, response):
        self.alphaA = response["alphaA"]
        self.snA = response["snA"]

    def verify_and_store_private_key_pair(self, Ts_z):
        """
        Step 4:
        snA* = T_alphaA*skA(Ts(z))
        verify snA* == snA
        store (skA, snA)
        """
        snA_star = self.chebyshev(self.alphaA * self.skA, Ts_z)

        if snA_star != self.snA:
            raise ValueError("GSS secret serial number verification failed")

        self.private_key_pair = {
            "skA": self.skA,
            "snA": self.snA,
        }

        return True
    
    def generate_registration_parameters(self):

        self.rK = secrets.randbelow(self.q - 1) + 1

        self.IDK_hash = int(hashlib.sha256(self.IDA.encode()).hexdigest(), 16) % self.q

        self.PKK = self.chebyshev(self.skA, self.z)
        self.TIDK = self.chebyshev(self.rK * self.IDK_hash, self.z)        

        return {
            "PKK": self.PKK,
            "TIDK": self.TIDK,
        }
    
    def respond_to_drone_registration_request(self):
        """
        Registration Step 2:
        GSS sends {PKK, TIDK} to Drone.
        """
        if not hasattr(self, "PKK") or not hasattr(self, "TIDK"):
            self.generate_registration_parameters()

        return {
            "PKK": self.PKK,
            "TIDK": self.TIDK,
        }
    
    def register_drone_on_blockchain(self, drone_message: dict, blockchain):
        """
        Step 5:
        GSS invokes smart contract Create() to store record
        """
        record = {
            "IDi": drone_message["IDi"],
            "PKi": drone_message["PKi"],
            "TIDi": drone_message["TIDi"],
        }

        blockchain.create_record(record)

        return record
    
    def process_drone_auth_message(self, message, blockchain):
        """
        GSS side authentication (partial)

        Receive {Ai, Di, tau_i}
        """

        import time

        Ai = message["Ai"]
        Di = message["Di"]
        tau_i = message["tau_i"]

        # ---- 1. Timestamp check ----
        current_time = int(time.time())
        if abs(current_time - tau_i) > 60:
            raise ValueError("Timestamp expired")

        # ---- 2. Compute BK ----
        shared_value = self.chebyshev(self.skA, Ai)

        BK = self._hash_to_key(str(shared_value) + str(self.TIDK))

        # ---- 3. Decrypt ----
        plaintext = self._xor_decrypt(Di, BK).decode()
        TIDi_str, Ci_str = plaintext.split("|")

        TIDi = int(TIDi_str)
        Ci = int(Ci_str)

        # ---- 4. Verify ----
        Ci_check = self._hash_to_int(
            str(Ai) + str(TIDi) + str(tau_i)
        )

        if Ci_check != Ci:
            raise ValueError("Ci verification failed")

        # ---- 5. Retrieve PKi from blockchain ----
        PKi = None
        for record in blockchain.get_all_records():
            if record["TIDi"] == TIDi:
                PKi = record["PKi"]
                break

        if PKi is None:
            raise ValueError("Drone not found in blockchain")

        # ---- 6. Select aK ----
        import secrets
        self.aK = secrets.randbelow(self.q - 1) + 1

    
        # ---- 7. Compute AK ----
        exponent = self.aK * self.skA * self.snA
        self.AK = self.chebyshev(exponent, PKi)

        # ---- 8. Compute SKK ----
        shared_Ai = self.chebyshev(exponent, Ai)

        # inside process_drone_auth_message(), replace SKK computation with this

        second_shared = self.chebyshev(self.rK * self.IDK_hash, TIDi)

        self.SKK = self._hash_to_key(
            str(shared_Ai) + str(second_shared)
        )

        # ---- 9. Compute CK ----
        data = (
            str(self.AK)
            + self.SKK.hex()
            + str(tau_i)
            + str(TIDi)
        )

        self.CK = self._hmac_with_key(BK, data)

        return {
            "AK": self.AK,
            "CK": self.CK,
        }