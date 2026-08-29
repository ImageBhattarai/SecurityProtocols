# gateway.py

import hashlib
import secrets

class Gateway:
    def __init__(self, IDgw):
        self.IDgw = IDgw
        self.kgw = None

    def hash_data(self, data):
        return hashlib.sha256(
            str(data).encode()
        ).hexdigest()
    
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

        return hex(result)[2:].zfill(
            max_len
        )

    def create_registration_request(self):
        return {
            "IDgw": self.IDgw
        }

    def receive_registration_response(self, response):
        self.kgw = response["kgw"]

        print(
            f"[Gateway {self.IDgw}] "
            f"Registration complete."
        )


    def register_device(self, registration_request):
        IDd = registration_request["IDd"]

        # Verify identity (simulated)
        verified = True

        if not verified:
            raise ValueError(
                "Device identity verification failed"
            )

        # kd = H(IDd || MKGW)
        kd = self.hash_data(
            f"{IDd}{self.kgw}"
        )

        # Store <kd, kgw> in TGW
        if not hasattr(self, "device_table"):
            self.device_table = {}

        self.device_table[IDd] = {
            "IDd": IDd,
            "kd": kd,
            "kgw": self.kgw
        }

        # Deliver <kd> to device
        return {
            "kd": kd
        }
    
    def process_fog_message(
        self,
        fog_response,
        tra,
        device
    ):
        alpha2 = fog_response["alpha2"]
        alpha6 = fog_response["alpha6"]
        alpha7 = fog_response["alpha7"]
        alpha8 = fog_response["alpha8"]

        alpha2_str = (
            f"{alpha2.x},{alpha2.y}"
        )

        kgw = self.kgw

        # Step 18
        r5 = self.xor_strings(
            alpha6,
            self.hash_data(
                f"{kgw}"
                f"{alpha2_str}"
            )
        ).lstrip("0")

        if r5 == "":
            r5 = "0"

        idd_hex = self.xor_strings(
            alpha7,
            self.hash_data(
                f"{alpha6}"
                f"{r5}"
                f"{kgw}"
            )
        ).lstrip("0")

        if len(idd_hex) % 2 != 0:
            idd_hex = "0" + idd_hex

        IDd = bytes.fromhex(idd_hex).decode()

        # Step 19
        expected_alpha8 = self.hash_data(
            f"{alpha2_str}"
            f"{alpha6}"
            f"{alpha7}"
            f"{r5}"
            f"{IDd}"
            f"{kgw}"
        )

        # Step 20
        if expected_alpha8 != alpha8:
            raise ValueError(
                "Gateway verification failed: "
                "alpha8 mismatch"
            )

        # Step 21
        r6 = secrets.randbelow(
            2**128
        )

        kd = device.kd
        r6_hex = hex(r6)[2:]

        self.r6 = r6_hex
        self.current_device_id = IDd
        self.current_kd = kd

        # Step 22
        alpha9 = self.xor_strings(
            self.hash_data(
                f"{kd}"
                f"{alpha2_str}"
            ),
            r6_hex
        )

        alpha10 = self.hash_data(
            f"{alpha2_str}"
            f"{alpha9}"
            f"{r6_hex}"
            f"{IDd}"
            f"{kd}"
        )

        # Step 23
        return {
            "alpha2": alpha2,
            "alpha9": alpha9,
            "alpha10": alpha10
        }
    

    def process_device_message(
        self,
        device_response,
        fog_response,
        device
    ):
        alpha11 = device_response["alpha11"]
        alpha12 = device_response["alpha12"]

        alpha2 = fog_response["alpha2"]

        alpha2_str = (
            f"{alpha2.x},{alpha2.y}"
        )

        alpha11_str = (
            f"{alpha11.x},{alpha11.y}"
        )

        kd = device.kd
        IDd = device.IDd

        # Recover r5 from fog response
        alpha6 = fog_response["alpha6"]

        r5 = self.xor_strings(
            alpha6,
            self.hash_data(
                f"{self.kgw}"
                f"{alpha2_str}"
            )
        ).lstrip("0")

        if r5 == "":
            r5 = "0"

        # Step 30
        r6 = self.r6
        kd = self.current_kd
        IDd = self.current_device_id

        expected_alpha12 = self.hash_data(
            f"{alpha2_str}"
            f"{alpha11_str}"
            f"{r6}"
            f"{kd}"
            f"{IDd}"
        )

        # Step 31
        if expected_alpha12 != alpha12:
            raise ValueError(
                "Gateway verification failed: "
                "alpha12 mismatch"
            )

        # Step 32
        alpha13 = self.hash_data(
            f"{alpha11_str}"
            f"{alpha2_str}"
            f"{IDd}"
            f"{r5}"
            f"{self.kgw}"
        )

        # Step 33
        return {
            "alpha11": alpha11,
            "alpha13": alpha13
        }