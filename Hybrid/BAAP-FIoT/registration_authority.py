# registration_authority.py

import hashlib
import secrets
from tinyec import registry


class RegistrationAuthority:
    def __init__(self):
        self.MKTRA = secrets.token_hex(32)

        self.curve = registry.get_curve("secp192r1")
        self.P = self.curve.g
        self.n = self.curve.field.n

        self.kTRA = secrets.randbelow(self.n - 1) + 1
        self.QTRA = self.kTRA * self.P

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()

    def generate_private_key(self):
        return secrets.randbelow(self.n - 1) + 1

    def generate_public_key(self, private_key):
        return private_key * self.P

    def encrypt(self, key, plaintext):
        return self.hash_data(f"{key}{plaintext}")

    def decrypt(self, key, ciphertext):
        return ciphertext

    def point_to_string(self, point):
        return f"{point.x},{point.y}"
    
    def xor_strings(
        self,
        str1,
        str2
    ):
        max_len = max(
            len(str1),
            len(str2)
        )

        result = (
            int(str1, 16)
            ^ int(str2, 16)
        )

        return hex(result)[2:].zfill(max_len)

    def get_public_params(self):
        return {
            "curve": self.curve,
            "P": self.P,
            "n": self.n,
            "QTRA": self.QTRA,
            "H": "SHA-256",
            "Ek": "Simulated symmetric encryption",
            "Dk": "Simulated symmetric decryption",
        }
    
    def register_fog_server(self, registration_request):
        IDfs = registration_request["IDfs"]
        Qfs = registration_request["Qfs"]

        rfs = secrets.randbelow(self.n - 1) + 1

        PIDfs = self.hash_data(
            f"{IDfs}{rfs}{self.MKTRA}"
        )

        TIDfs = self.hash_data(
            f"{PIDfs}{rfs}{self.MKTRA}"
        )

        if not hasattr(self, "fog_server_table"):
            self.fog_server_table = {}

        self.fog_server_table[IDfs] = {
            "IDfs": IDfs,
            "Qfs": Qfs,
            "PIDfs": PIDfs,
            "TIDfs": TIDfs,
            "rfs": rfs
        }

        return {
            "PIDfs": PIDfs,
            "TIDfs": TIDfs
        }
    
    def register_cloud_server(self, registration_request):
        IDcs = registration_request["IDcs"]
        Qcs = registration_request["Qcs"]

        rcs = secrets.randbelow(self.n - 1) + 1

        PIDcs = self.hash_data(
            f"{IDcs}{rcs}{self.MKTRA}"
        )

        TIDcs = self.hash_data(
            f"{PIDcs}{rcs}{self.MKTRA}"
        )

        if not hasattr(self, "cloud_server_table"):
            self.cloud_server_table = {}

        self.cloud_server_table[IDcs] = {
            "IDcs": IDcs,
            "Qcs": Qcs,
            "PIDcs": PIDcs,
            "TIDcs": TIDcs,
            "rcs": rcs
        }

        return {
            "PIDcs": PIDcs,
            "TIDcs": TIDcs
        }
    
    def register_gateway(self, registration_request):
        IDgw = registration_request["IDgw"]

        # Verify identity (simulated)
        verified = True

        if not verified:
            raise ValueError(
                "Gateway identity verification failed"
            )

        # kgw = H(IDgw || MKTRA)
        kgw = self.hash_data(
            f"{IDgw}{self.MKTRA}"
        )

        # Store <IDgw, kgw> in TTRA
        if not hasattr(self, "gateway_table"):
            self.gateway_table = {}

        self.gateway_table[IDgw] = {
            "IDgw": IDgw,
            "kgw": kgw
        }

        # Deliver <kgw>
        return {
            "kgw": kgw
        }
    
    def register_user(
        self,
        registration_request
    ):
        IDu = registration_request["IDu"]
        PWDu = registration_request["PWDu"]
        Qu = registration_request["Qu"]

        # Step 5
        r2 = (
            secrets.randbelow(self.n - 1)
            + 1
        )

        Tu = 1

        Au = self.hash_data(
            f"{IDu}"
            f"{self.kTRA}"
            f"{Tu}"
        )

        # Step 6
        Bu = self.xor_strings(
            self.hash_data(
                f"{PWDu}{IDu}"
            ),
            Au
        )
        

        Cu = self.xor_strings(
            Bu,
            hex(r2)[2:]
        )

        # Step 7
        if not hasattr(
            self,
            "user_table"
        ):
            self.user_table = {}

        self.user_table[IDu] = {
            "IDu": IDu,
            "Tu": Tu,
            "r2": r2,
            "status": 1,
            "Qu": Qu
        }

        # Step 8
        return {
            "Bu": Bu,
            "Cu": Cu,
            "QTRA": self.QTRA,
            "P": self.P
        }