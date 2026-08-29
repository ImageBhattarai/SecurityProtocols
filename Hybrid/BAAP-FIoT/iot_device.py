# iot_device.py

import hashlib
import secrets


class IoTDevice:
    def __init__(self, IDd):
        self.IDd = IDd
        self.kd = None

    def hash_data(self, data):
        return hashlib.sha256(
            str(data).encode()
        ).hexdigest()

    def create_registration_request(self):
        return {
            "IDd": self.IDd
        }
    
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

    def receive_registration_response(self, response):
        self.kd = response["kd"]

        print(
            f"[Device {self.IDd}] "
            f"Registration complete."
        )

    def process_gateway_message(
        self,
        gateway_response,
        public_params
    ):
        alpha2 = gateway_response["alpha2"]
        alpha9 = gateway_response["alpha9"]
        alpha10 = gateway_response["alpha10"]

        P = public_params["P"]
        n = public_params["n"]

        alpha2_str = (
            f"{alpha2.x},{alpha2.y}"
        )

        # Step 24
        # r6 = self.xor_strings(
        #     alpha9,
        #     self.hash_data(
        #         f"{self.kd}"
        #         f"{alpha2_str}"
        #     )
        # )

        r6 = self.xor_strings(
            alpha9,
            self.hash_data(
                f"{self.kd}"
                f"{alpha2_str}"
            )
        ).lstrip("0")

        if r6 == "":
            r6 = "0"

        expected_alpha10 = self.hash_data(
            f"{alpha2_str}"
            f"{alpha9}"
            f"{r6}"
            f"{self.IDd}"
            f"{self.kd}"
        )

        # Step 25
        if expected_alpha10 != alpha10:
            raise ValueError(
                "IoT Device verification failed: "
                "alpha10 mismatch"
            )

        # Step 26
        r7 = secrets.randbelow(
            n - 1
        ) + 1

        alpha = r7 * alpha2
        alpha11 = r7 * P

        alpha_str = (
            f"{alpha.x},{alpha.y}"
        )

        alpha11_str = (
            f"{alpha11.x},{alpha11.y}"
        )

        # Step 27
        session_key = self.hash_data(
            f"{alpha2_str}"
            f"{alpha11_str}"
            f"{alpha_str}"
        )

        # Step 28
        alpha12 = self.hash_data(
            f"{alpha2_str}"
            f"{alpha11_str}"
            f"{r6}"
            f"{self.kd}"
            f"{self.IDd}"
        )

        self.session_key = (
            session_key
        )

        self.r7 = r7
        self.alpha = alpha

        # Step 29
        return {
            "alpha11": alpha11,
            "alpha12": alpha12
        }