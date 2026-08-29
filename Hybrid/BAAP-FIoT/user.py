# user.py

import hashlib
import secrets


class User:
    def __init__(self, IDu, PWu, public_params):
        self.IDu = IDu
        self.PWu = PWu
        self.public_params = public_params

        self.P = public_params["P"]
        self.n = public_params["n"]

        # Step 2
        self.r1 = secrets.randbelow(self.n - 1) + 1
        self.PWDu = self.hash_data(
            f"{self.PWu}{self.r1}"
        )

        # Step 3
        self.ku = secrets.randbelow(self.n - 1) + 1
        self.Qu = self.ku * self.P

        # Stored after registration
        self.Du = None
        self.Eu = None
        self.r3 = None
        self.Fu = None
        self.QTRA = None
        self.n0 = None

    def hash_data(self, data):
        return hashlib.sha256(
            str(data).encode()
        ).hexdigest()

    def xor_strings(self, str1, str2):
        max_len = max(len(str1), len(str2))

        result = (
            int(str1, 16)
            ^ int(str2, 16)
        )

        return hex(result)[2:].zfill(max_len)
    
    
    def point_to_string(self, point):
        return f"{point.x},{point.y}"


    def string_to_hex(self, value):
        return value.encode().hex()


    def hex_to_string(self, value):
        return bytes.fromhex(value).decode()

    # Step 4
    def create_registration_request(self):
        return {
            "IDu": self.IDu,
            "PWDu": self.PWDu,
            "Qu": self.Qu
        }

    def receive_registration_response(self, response):
        self.Bu = response["Bu"]
        self.Cu = response["Cu"]
        self.QTRA = response["QTRA"]
        self.P = response["P"]

        self.r3 = secrets.randbelow(self.n - 1) + 1

        Au = self.xor_strings(
            self.Bu,
            self.hash_data(f"{self.PWDu}{self.IDu}")
        )

        PWDu_new = self.hash_data(f"{self.PWu}{self.r3}")
        self.PWDu = PWDu_new

        n0 = self.n

        Du = int(
            self.hash_data(f"{self.IDu}{PWDu_new}{Au}"),
            16
        ) % n0

        Du_hex = hex(Du)[2:]

        Eu = self.xor_strings(
            self.hash_data(f"{self.IDu}{PWDu_new}"),
            Au
        )

        r2 = self.xor_strings(
            self.Bu,
            self.Cu
        )

        Fu = self.xor_strings(
            Du_hex,
            r2
        )

        self.Du = Du_hex
        self.Eu = Eu
        self.Fu = Fu
        self.n0 = n0

    def create_login_request(self, IDu_input, PWu_input, IDd):
        if IDu_input != self.IDu:
            raise ValueError("Login failed: invalid identity")

        # PWDu = H(PWu || r3)
        PWDu = self.hash_data(
            f"{PWu_input}{self.r3}"
        )

        # Recover Au from Eu
        # Eu = H(IDu || PWDu_new) XOR Au
        Au = self.xor_strings(
            self.Eu,
            self.hash_data(
                f"{self.IDu}{PWDu}"
            )
        )

        # Verify Du
        Du_check = int(
            self.hash_data(
                f"{self.IDu}{PWDu}{Au}"
            ),
            16
        ) % self.n0

        Du_check_hex = hex(Du_check)[2:]

        if Du_check_hex != self.Du:
            raise ValueError("Login failed: invalid password")

        # random r4
        r4 = secrets.randbelow(self.n - 1) + 1

        # r2 = self.xor_strings(
        #     self.Du,
        #     self.Fu
        # )

        r2 = self.xor_strings(
            self.Du,
            self.Fu
        ).lstrip("0")

        if r2 == "":
            r2 = "0"

        # alpha1 = r4.QTRA
        alpha1 = r4 * self.QTRA

        self.current_r4 = r4
        self.current_alpha1 = alpha1
        self.current_Au = Au

        # alpha2 = r4.P
        alpha2 = r4 * self.P

        alpha1_str = self.point_to_string(alpha1)
        alpha2_str = self.point_to_string(alpha2)

        # alpha3 = H(alpha1 || alpha2) XOR H(IDu || r2)
        alpha3 = self.xor_strings(
            self.hash_data(f"{alpha1_str}{alpha2_str}"),
            self.hash_data(f"{self.IDu}{r2}")
        )

        # alpha4 = H(alpha1 || alpha2 || alpha3) XOR IDd
        alpha4 = self.xor_strings(
            self.hash_data(f"{alpha1_str}{alpha2_str}{alpha3}"),
            self.string_to_hex(IDd)
        )

        # alpha5 = H(Au || IDu || alpha1 || alpha2 || IDd)
        alpha5 = self.hash_data(
            f"{Au}{self.IDu}{alpha1_str}{alpha2_str}{IDd}"
        )

        return {
            "alpha2": alpha2,
            "alpha3": alpha3,
            "alpha4": alpha4,
            "alpha5": alpha5
        }
    
    def process_fog_final_response(
        self,
        fog_final_response,
        login_request
    ):
        alpha11 = fog_final_response["alpha11"]
        alpha14 = fog_final_response["alpha14"]

        alpha2 = login_request["alpha2"]

        alpha1 = self.current_alpha1
        Au = self.current_Au
        r4 = self.current_r4

        alpha1_str = self.point_to_string(alpha1)
        alpha2_str = self.point_to_string(alpha2)
        alpha11_str = self.point_to_string(alpha11)

        # Step 38
        expected_alpha14 = self.hash_data(
            f"{alpha1_str}"
            f"{alpha2_str}"
            f"{self.IDu}"
            f"{Au}"
            f"{alpha11_str}"
        )

        # Step 39
        if expected_alpha14 != alpha14:
            raise ValueError(
                "User verification failed: alpha14 mismatch"
            )

        # Step 40
        shared_point = r4 * alpha11
        shared_point_str = self.point_to_string(shared_point)

        session_key = self.hash_data(
            f"{alpha2_str}"
            f"{alpha11_str}"
            f"{shared_point_str}"
        )

        self.session_key = session_key

        return session_key