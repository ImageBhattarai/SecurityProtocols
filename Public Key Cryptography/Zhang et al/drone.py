# drone.py

import secrets


class Drone:
    def __init__(self, IDA: str, public_params):
        self.IDA = IDA

        self.q = public_params["q"]
        self.z = public_params["z"]

        # Chebyshev function reference
        self.chebyshev = lambda n, x: pow(x, n, self.q)

        # private/public keys
        self.skA = None
        self.PKA = None

    
    def _hmac_with_key(self, key: bytes, data: str) -> bytes:
        import hashlib
        return hashlib.pbkdf2_hmac("sha256", data.encode(), key, 1)

    def _hash_to_int(self, data: str) -> int:
        import hashlib
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q


    def _hash_to_key(self, data: str) -> bytes:
        import hashlib
        return hashlib.sha256(data.encode()).digest()


    def _xor_encrypt(self, data: bytes, key: bytes) -> bytes:
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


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

        snA_star = self.chebyshev(self.alphaA * self.skA, Ts_z)

        if snA_star != self.snA:
            raise ValueError("Drone secret serial number verification failed")

        self.private_key_pair = {
            "skA": self.skA,
            "snA": self.snA,
        }

        return True
    
    def request_gss_registration(self):

        return {
            "request": "register_drone",
            "IDA": self.IDA,
        }
    
    def receive_gss_public_parameters(self, response):
        """
        Drone stores GSS public key and pseudo-identity.
        """
        self.PKK = response["PKK"]
        self.TIDK = response["TIDK"]

        self.gss_public_info = {
            "PKK": self.PKK,
            "TIDK": self.TIDK,
        }

    def generate_drone_registration_parameters(self):
        """
        Registration Step 3:
        PKi = T_ski(z)
        TIDi = T_(ri * IDi)(z)
        """
        import hashlib
        import secrets

        self.ri = secrets.randbelow(self.q - 1) + 1

        self.IDi_hash = int(hashlib.sha256(self.IDA.encode()).hexdigest(), 16) % self.q


        self.PKi = self.chebyshev(self.skA, self.z)
        self.TIDi = self.chebyshev(self.ri * self.IDi_hash, self.z)
        return {
            "PKi": self.PKi,
            "TIDi": self.TIDi,
        }
    
    def create_gss_registration_message(self):
        """
        Registration Step 4:
        Drone sends {IDi, PKi, TIDi} to GSS.
        """
        if not hasattr(self, "PKi") or not hasattr(self, "TIDi"):
            self.generate_drone_registration_parameters()

        return {
            "IDi": self.IDA,
            "PKi": self.PKi,
            "TIDi": self.TIDi,
        }
    
    def create_auth_message_for_gss(self):

        import time
        import hashlib
        import secrets

        self.ai = secrets.randbelow(self.q - 1) + 1

        exponent = self.ai * self.skA * self.snA

        self.Ai = self.chebyshev(exponent, self.z)

        shared_value = self.chebyshev(exponent, self.PKK)

        self.Bi = self._hash_to_key(str(shared_value) + str(self.TIDK))

        self.tau_i = int(time.time())

        self.Ci = self._hash_to_int(
            str(self.Ai) + str(self.TIDi) + str(self.tau_i)
        )

        plaintext = f"{self.TIDi}|{self.Ci}".encode()

        self.Di = self._xor_encrypt(plaintext, self.Bi)

        return {
            "Ai": self.Ai,
            "Di": self.Di,
            "tau_i": self.tau_i,
        }
    
    def process_gss_response(self, response):
        """
        Drone verifies GSS response.

        SKi = h(T_(ai*sni)(AK) || T_(ri*IDi)(TIDK))
        Verify HMAC_Bi(AK || SKi || tau_i || TIDi) == CK
        """
        AK = response["AK"]
        CK = response["CK"]

        first_shared = self.chebyshev(self.ai * self.snA, AK)
        second_shared = self.chebyshev(self.ri * self.IDi_hash, self.TIDK)

        self.SKi = self._hash_to_key(
            str(first_shared) + str(second_shared)
        )

        data = (
            str(AK)
            + self.SKi.hex()
            + str(self.tau_i)
            + str(self.TIDi)
        )

        CK_check = self._hmac_with_key(self.Bi, data)

        if CK_check != CK:
            raise ValueError("GSS authentication failed")

        return self.SKi