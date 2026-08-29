# ground_station.py

import hashlib


class GroundStation:
    def __init__(self, station_id):
        self.station_id = station_id
        self.private_key = None
        self.public_key = None

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()
    
    def xor_strings(self, str1, str2):
        max_len = max(len(str1), len(str2))
        result = int(str1, 16) ^ int(str2, 16)
        return hex(result)[2:].zfill(max_len)


    def hex_to_string(self, value):
        value = value.lstrip("0")

        if len(value) % 2 != 0:
            value = "0" + value

        return bytes.fromhex(value).decode()

    def receive_private_key(self, private_key):
        self.private_key = private_key

    def enroll_drone(
        self,
        drone,
        enrollment_message,
        blockchain
    ):
        # Step 6
        assigned_tasks = [
            "temperature",
            "camera",
            "humidity"
        ]

        drone.receive_tasks(
            assigned_tasks
        )

        # Step 7
        transaction = {
            "IDi":
            enrollment_message["IDi"],

            "PIDi":
            enrollment_message["PIDi"],

            "PUi":
            enrollment_message["PUi"],

            "puki":
            enrollment_message["puki"],

            "r":
            enrollment_message["r"],

            "Ti":
            assigned_tasks
        }

        blockchain.blocks.append(
            transaction
        )

        print(
            f"[Ground Station "
            f"{self.station_id}] "
            f"Drone enrolled"
        )

        return assigned_tasks
    
    def process_authentication_request(
        self,
        auth_request,
        system_admin,
        blockchain
    ):
        PIDi = auth_request["PIDi"]
        pol_pu_i = auth_request["polPU_i"]
        hi_1 = auth_request["Hi_1"]
        hi_2 = auth_request["Hi_2"]
        hi_3 = auth_request["Hi_3"]
        hi_4 = auth_request["Hi_4"]

        # Step 6: ReadTrans(PIDi)
        drone_record = blockchain.read_drone_transaction(PIDi)

        IDi = drone_record["IDi"]
        PUi = drone_record["PUi"]
        Ti = drone_record["Ti"]

        # IDi'' = Hi.1 XOR H(PIDi || PUi || polPU_i)
        recovered_id_hex = self.xor_strings(
            hi_1,
            self.hash_data(f"{PIDi}{PUi}{pol_pu_i}")
        )

        recovered_id = self.hex_to_string(recovered_id_hex)

        if recovered_id != IDi:
            raise ValueError("Authentication failed: drone ID mismatch")

        # ti.z' = Hi.2 XOR H(PIDi || PUi || polPU_i || IDi)
        recovered_task_hex = self.xor_strings(
            hi_2,
            self.hash_data(f"{PIDi}{PUi}{pol_pu_i}{IDi}")
        )

        task_type = self.hex_to_string(recovered_task_hex)

        if task_type not in Ti:
            raise ValueError("Authentication failed: task not authorized")

        # s' = Hi.3 XOR H(PIDi || PUi || polPU_i || IDi || ti.z)
        recovered_s = self.xor_strings(
            hi_3,
            self.hash_data(f"{PIDi}{PUi}{pol_pu_i}{IDi}{task_type}")
        ).lstrip("0")

        if recovered_s == "":
            recovered_s = "0"

        # Step 7: polPR_GSj = T(PR_GSj)(polPU_i)
        pol_pr_gsj = system_admin.chebyshev(
            self.private_key,
            pol_pu_i
        )

        self.current_pid = PIDi
        self.current_id = IDi
        self.current_task = task_type
        self.current_s = recovered_s
        self.current_pu_i = PUi
        self.current_pol_pu_i = pol_pu_i
        self.current_pol_pr_gsj = pol_pr_gsj

        return {
            "PIDi": PIDi,
            "IDi": IDi,
            "task_type": task_type,
            "s": recovered_s,
            "polPR_GSj": pol_pr_gsj
        }
    
    def complete_authentication_response(
        self,
        auth_request,
        system_admin
    ):
        PIDi = self.current_pid
        IDi = self.current_id
        task_type = self.current_task
        s = self.current_s
        PUi = self.current_pu_i
        pol_pu_i = self.current_pol_pu_i
        pol_pr_gsj = self.current_pol_pr_gsj

        hi_4 = auth_request["Hi_4"]

        # Step 8
        expected_hi_4 = self.hash_data(
            f"{PIDi}{PUi}{pol_pu_i}{IDi}{task_type}{s}{pol_pr_gsj}"
        )

        if expected_hi_4 != hi_4:
            raise ValueError(
                "Authentication failed: Hi_4 mismatch"
            )

        # Step 9
        import secrets

        u = secrets.randbelow(10**6) + 1

        gs_hash_int = int(
            self.hash_data(self.station_id)[:8],
            16
        )

        task_hash_int = int(
            self.hash_data(task_type)[:8],
            16
        )

        response_degree = (
            u
            * self.private_key
            * gs_hash_int
            * task_hash_int
        )

        pol_pu_gsj = system_admin.chebyshev(
            response_degree,
            PUi
        )

        # Step 10
        hj_1 = self.hash_data(
            f"{self.station_id}{PIDi}{task_type}{s}{pol_pu_gsj}"
        )

        session_key = system_admin.chebyshev(
            response_degree,
            pol_pu_i
        )

        self.session_key = session_key
        self.current_u = u
        self.current_pol_pu_gsj = pol_pu_gsj

        return {
            "GSj": self.station_id,
            "polPU_GSj": pol_pu_gsj,
            "Hj_1": hj_1
        }