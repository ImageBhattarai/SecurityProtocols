# drone.py

import hashlib
import secrets


class Drone:
    def __init__(self, drone_id):
        self.drone_id = drone_id

        self.challenge = None
        self.response = None

        self.private_key = None
        self.public_key = None

        self.pid = None
        self.random_r = None

        self.trapdoor_key = None
        self.public_chameleon_key = None

        self.tasks = []

    def xor_strings(self, str1, str2):
        max_len = max(len(str1), len(str2))
        result = int(str1, 16) ^ int(str2, 16)
        return hex(result)[2:].zfill(max_len)


    def string_to_hex(self, value):
        return value.encode().hex()

    def hash_data(self, data):
        return hashlib.sha256(
            str(data).encode()
        ).hexdigest()

    # Simulated PUF
    def puf(self, challenge):
        return self.hash_data(
            f"PUF_{challenge}"
        )

    def enroll(self, system_admin):
        print(
            f"[Drone {self.drone_id}] Starting enrollment"
        )

        # Step 1
        self.challenge = (
            secrets.randbelow(10**6) + 1
        )

        self.response = self.puf(
            self.challenge
        )

        # Step 2
        self.private_key = self.response

        self.public_key = (
            system_admin.chebyshev(
                int(
                    self.response[:8],
                    16
                )
            )
        )

        # Step 3
        self.random_r = (
            secrets.randbelow(10**6)
        )

        self.pid = self.hash_data(
            f"{self.drone_id}"
            f"{self.public_key}"
            f"{self.random_r}"
        )

        # Step 4
        (
            self.trapdoor_key,
            self.public_chameleon_key
        ) = system_admin.ckeygen(
            self.response
        )

        # Step 5
        enrollment_message = {
            "IDi": self.drone_id,
            "PIDi": self.pid,
            "PUi": self.public_key,
            "puki": self.public_chameleon_key,
            "r": self.random_r
        }

        print(
            f"[Drone {self.drone_id}] "
            f"Enrollment request created"
        )

        return enrollment_message

    def receive_tasks(
        self,
        task_list
    ):
        self.tasks = task_list

        # Step 8
        self.response = None
        self.trapdoor_key = None

        print(
            f"[Drone {self.drone_id}] "
            f"Enrollment complete"
        )
    
    def create_authentication_request(
        self,
        system_admin,
        blockchain,
        target_ground_station,
        task_type
    ):
        # Step 1
        resi = self.puf(self.challenge)

        PUi = system_admin.chebyshev(
            int(resi[:8], 16)
        )

        PIDi = self.hash_data(
            f"{self.drone_id}"
            f"{PUi}"
            f"{self.random_r}"
        )

        # Step 2
        s = secrets.randbelow(10**6) + 1
        s_hex = hex(s)[2:]

        secret_degree = (
            s
            * int(resi[:8], 16)
            * int(self.hash_data(self.drone_id)[:8], 16)
        )

        pol_pu_i = system_admin.chebyshev(
            secret_degree
        )

        # Step 3
        PU_GSj = blockchain.read_ground_station_public_key(
            target_ground_station.station_id
        )

        # Step 4
        pol_pr_i = system_admin.chebyshev(
            secret_degree,
            PU_GSj
        )

        # Step 5
        h_i_1 = self.xor_strings(
            self.string_to_hex(self.drone_id),
            self.hash_data(
                f"{PIDi}{PUi}{pol_pu_i}"
            )
        )

        h_i_2 = self.xor_strings(
            self.string_to_hex(task_type),
            self.hash_data(
                f"{PIDi}{PUi}{pol_pu_i}{self.drone_id}"
            )
        )

        h_i_3 = self.xor_strings(
            s_hex,
            self.hash_data(
                f"{PIDi}{PUi}{pol_pu_i}{self.drone_id}{task_type}"
            )
        )
        h_i_4 = self.hash_data(
            f"{PIDi}{PUi}{pol_pu_i}{self.drone_id}{task_type}{s_hex}{pol_pr_i}"
        )

        self.current_s = s_hex
        self.current_task_type = task_type
        self.current_pol_pu_i = pol_pu_i
        self.current_pid = PIDi
        self.current_public_key = PUi

        # req_i_auth
        return {
            "PIDi": PIDi,
            "polPU_i": pol_pu_i,
            "Hi_1": h_i_1,
            "Hi_2": h_i_2,
            "Hi_3": h_i_3,
            "Hi_4": h_i_4
        }
    
    def process_authentication_response(
        self,
        auth_response
    ):
        GSj = auth_response["GSj"]
        pol_pu_gsj = auth_response["polPU_GSj"]
        hj_1 = auth_response["Hj_1"]

        PIDi = self.current_pid
        task_type = self.current_task_type
        s = self.current_s

        # Step 11
        expected_hj_1 = self.hash_data(
            f"{GSj}{PIDi}{task_type}{s}{pol_pu_gsj}"
        )

        if expected_hj_1 != hj_1:
            raise ValueError(
                "Authentication failed: Hj_1 mismatch"
            )

        # Session key:
        # SK_i,j = T(s * IDi)(polPU_GSj)

        id_hash_int = int(
            self.hash_data(self.drone_id)[:8],
            16
        )

        s_int = int(s, 16)

        session_degree = (
            s_int
            * id_hash_int
        )

        session_key = pow(
            int(pol_pu_gsj),
            session_degree,
            1000000007
        )

        self.session_key = session_key

        print(
            f"[Drone {self.drone_id}] "
            f"Authentication successful."
        )

        return session_key