# fog_server.py

import hashlib
import secrets


class FogServer:
    def __init__(self, IDfs, public_params):
        self.IDfs = IDfs
        self.public_params = public_params

        self.curve = public_params["curve"]
        self.P = public_params["P"]
        self.n = public_params["n"]

        self.kfs = secrets.randbelow(self.n - 1) + 1
        self.Qfs = self.kfs * self.P

        self.PIDfs = None
        self.TIDfs = None

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()
    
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
            "IDfs": self.IDfs,
            "Qfs": self.Qfs
        }

    def receive_registration_response(self, response):
        self.PIDfs = response["PIDfs"]
        self.TIDfs = response["TIDfs"]

    
    def process_login_request(
        self,
        login_request,
        tra,
        gateway
    ):
        alpha2 = login_request["alpha2"]
        alpha3 = login_request["alpha3"]
        alpha4 = login_request["alpha4"]
        alpha5 = login_request["alpha5"]

        # Step 9
        # alpha1 = kTRA . alpha2
        alpha1 = tra.kTRA * alpha2

        alpha1_str = (
            f"{alpha1.x},{alpha1.y}"
        )

        alpha2_str = (
            f"{alpha2.x},{alpha2.y}"
        )

        # Recover (IDu || r2)
        idu_r2_hash = self.xor_strings(
            self.hash_data(
                f"{alpha1_str}"
                f"{alpha2_str}"
            ),
            alpha3
        )

        # Step 10 + 11
        matched_user = None
        recovered_r2 = None
        Au = None

        for IDu, user_data in (
            tra.user_table.items()
        ):
            Tu = user_data["Tu"]

            Au_candidate = self.hash_data(
                f"{IDu}"
                f"{tra.kTRA}"
                f"{Tu}"
            )

            r2_candidate = user_data["r2"]

            expected_hash = self.hash_data(
                f"{IDu}"
                f"{hex(r2_candidate)[2:]}"
            )

            if expected_hash == idu_r2_hash:
                matched_user = IDu
                recovered_r2 = (
                    hex(r2_candidate)[2:]
                )
                Au = Au_candidate
                break

        if matched_user is None:
            raise ValueError(
                "Login failed: "
                "unable to recover user"
            )

        # Recover IDd
        idd_hex = self.xor_strings(
            alpha4,
            self.hash_data(
                f"{alpha1_str}"
                f"{alpha2_str}"
                f"{alpha3}"
            )
        )

        # IDd = bytes.fromhex(
        #     idd_hex
        # ).decode()

        idd_hex = idd_hex.lstrip("0")

        if len(idd_hex) % 2 != 0:
            idd_hex = "0" + idd_hex

        IDd = bytes.fromhex(idd_hex).decode()

        # Step 12
        expected_alpha5 = self.hash_data(
            f"{Au}"
            f"{matched_user}"
            f"{alpha1_str}"
            f"{alpha2_str}"
            f"{IDd}"
        )

        # Step 13
        if expected_alpha5 != alpha5:
            raise ValueError(
                "Login failed: "
                "alpha5 verification failed"
            )
        
        # Step 14
        r5 = (
            secrets.randbelow(
                self.n - 1
            ) + 1
        )

        kgw = gateway.kgw

        r5_hex = hex(r5)[2:]

        self.current_kgw = kgw
        self.current_r5 = r5_hex
        self.current_IDd = IDd
        self.current_Au = Au
        self.current_IDu = IDu
        self.current_alpha1 = alpha1

        alpha6 = self.xor_strings(
            self.hash_data(
                f"{kgw}"
                f"{alpha2_str}"
            ),
            r5_hex
        )

        alpha7 = self.xor_strings(
            self.hash_data(
                f"{alpha6}"
                f"{r5_hex}"
                f"{kgw}"
            ),
            IDd.encode().hex()
        )

        alpha8 = self.hash_data(
            f"{alpha2_str}"
            f"{alpha6}"
            f"{alpha7}"
            f"{r5_hex}"
            f"{IDd}"
            f"{kgw}"
        )

        # Step 17
        return {
            "alpha2": alpha2,
            "alpha6": alpha6,
            "alpha7": alpha7,
            "alpha8": alpha8
        }
    

    def process_gateway_response(
        self,
        gateway_response,
        login_request,
        user
    ):
        alpha11 = gateway_response["alpha11"]
        alpha13 = gateway_response["alpha13"]

        alpha2 = login_request["alpha2"]

        alpha2_str = (
            f"{alpha2.x},{alpha2.y}"
        )

        alpha11_str = (
            f"{alpha11.x},{alpha11.y}"
        )

        # Recover values stored earlier
        r5 = self.current_r5
        IDd = self.current_IDd
        Au = self.current_Au
        IDu = self.current_IDu
        alpha1 = self.current_alpha1

        alpha1_str = (
            f"{alpha1.x},{alpha1.y}"
        )

        # Step 34
        expected_alpha13 = self.hash_data(
            f"{alpha11_str}"
            f"{alpha2_str}"
            f"{IDd}"
            f"{r5}"
            f"{self.current_kgw}"
        )

        # Step 35
        if expected_alpha13 != alpha13:
            raise ValueError(
                "Fog Server verification failed: "
                "alpha13 mismatch"
            )

        # Step 36
        alpha14 = self.hash_data(
            f"{alpha1_str}"
            f"{alpha2_str}"
            f"{IDu}"
            f"{Au}"
            f"{alpha11_str}"
        )

        # Step 37
        return {
            "alpha11": alpha11,
            "alpha14": alpha14
        }