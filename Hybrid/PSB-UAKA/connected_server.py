import hashlib
import secrets
import time
from merkle_tree import MerkleTree

import hmac
import json


class ConnectedServer:
    def __init__(self, server_id):
        self.server_id = server_id
        self.master_key = secrets.token_hex(32)
        self.pid_k = self.hash_data(server_id)

        self.drone_commitments = {}

    # -------------------------
    # Helper Functions
    # -------------------------

    def hash_data(self, data):
        return hashlib.sha256(
            str(data).encode()
        ).hexdigest()

    # def xor_strings(self, str1, str2):
    #     return hex(
    #         int(str1, 16) ^ int(str2, 16)
    #     )[2:]

    def xor_strings(self, str1, str2):
        max_len = max(len(str1), len(str2))
        result = int(str1, 16) ^ int(str2, 16)
        return hex(result)[2:].zfill(max_len)
    

    def prf(self, key, message):
        hash_hex = hashlib.sha256(f"{key}{message}".encode()).hexdigest()
        return int(hash_hex, 16)

    def generate_random_number(self):
        return secrets.randbelow(10**9)
    

    def hmac_data(self, key, message):
        return hmac.new(
            str(key).encode(),
            str(message).encode(),
            hashlib.sha256
        ).hexdigest()


    def serialize_proof(self, proof):
        return json.dumps(proof, sort_keys=True)


    def verify_timestamp(self, timestamp, allowed_window=300):
        return abs(int(time.time()) - timestamp) <= allowed_window

    # -------------------------
    # DR1
    # -------------------------

    def drone_registration(
        self,
        drone,
        blockchain
    ):

        # Step 1: Generate ri
        ri = self.generate_random_number()

        # Step 2: Real identity
        id_dri = drone.drone_id

        # Step 3: PID_DRi
        pid_dri = self.hash_data(
            f"{id_dri}{ri}"
        )

        # Step 4: Ri
        hash_value = self.hash_data(
            f"{pid_dri}{self.pid_k}{self.master_key}"
        )

        ri_hex = hex(ri)[2:]

        Ri = self.xor_strings(
            ri_hex,
            hash_value
        )

        # Step 5: Personalized challenge
        ch0_d = self.prf(
            self.master_key,
            f"{id_dri}{ri}"
        )

        # Step 6:
        drone.receive_registration_data(
            pid_dri,
            ri,
            ch0_d
        )

        # Step 7:
        blockchain.register_drone(
            pid_dri
        )

        return {
            "PID_DRi": pid_dri,
            "Ri": Ri,
            "challenge_d0": ch0_d
        }
    
    def store_drone_commitment(self, pid_drone, c_dri):
        self.drone_commitments[pid_drone] = c_dri


    # connected_server.py

    def user_registration_ur1(self, user):
        # rs ∈ Z*p
        rs = self.generate_random_number()

        # PIDj = H(IDj || rs)
        pid_j = self.hash_data(f"{user.user_id}{rs}")

        # PIDk = H(IDk || rs)
        pid_k = self.hash_data(f"{self.server_id}{rs}")

        # ch0 = PRF_KS(IDj || rs)
        ch0 = self.prf(
            self.master_key,
            f"{user.user_id}{rs}"
        )

        # Send {IDj, PIDj, ch0} to Uj
        user.receive_registration_data(
            user.user_id,
            pid_j,
            pid_k,
            ch0
        )

        return {
            "IDj": user.user_id,
            "PIDj": pid_j,
            "PIDk": pid_k,
            "rs": rs,
            "ch0": ch0
        }
    

    def store_user_registration_ur2(self, user, ec_user, allow_list):
        if not hasattr(self, "user_registry"):
            self.user_registry = {}

        self.user_registry[user.pid_user] = {
            "ECj": ec_user,
            "AllowListU": allow_list,
            "status": "active"
        }




    def user_registration_ur3(self, user, blockchain, ec_user, allow_list):

        # Keep only active drones
        active_allow_list = []

        for pid_drone in allow_list:
            drone_status = blockchain.get_drone_status(pid_drone)

            if drone_status and drone_status["status"] == "active":
                active_allow_list.append(pid_drone)

        # slist, ridx ∈ Z*p
        slist = self.generate_random_number()
        ridx = self.generate_random_number()

        # timestamp
        ts = int(time.time())

        # hi = H(PID_DRi || slist)
        h_values = [
            self.hash_data(f"{pid_drone}{slist}")
            for pid_drone in active_allow_list
        ]

        # (Rootj, {pi_i}) = Merkle.Gen(h1,...,hn)
        merkle_tree = MerkleTree(h_values)
        root_j = merkle_tree.build_tree()
        proofs = merkle_tree.generate_all_proofs()

        # TECj = ECj XOR H(slist || PIDj)
        tec_j = self.xor_strings(
            ec_user,
            self.hash_data(f"{slist}{user.pid_user}")
        )

        # Ridx = ridx XOR H(slist || ECj)
        ridx_masked = self.xor_strings(
            hex(ridx)[2:],
            self.hash_data(f"{slist}{ec_user}")
        )

        # version number
        ver_j = 1

        # Indexj = H(PIDj || verj || ridx)
        index_j = self.hash_data(f"{user.pid_user}{ver_j}{ridx}")

        # Submit {Indexj, Rootj, ts} to blockchain
        blockchain.store_user_merkle_root(index_j, root_j, ts)

        # Store locally at CSk
        if not hasattr(self, "user_auth_registry"):
            self.user_auth_registry = {}

        self.user_auth_registry[user.pid_user] = {
            "PIDj": user.pid_user,
            "PIDk": user.pid_k,
            "Indexj": index_j,
            "slist": slist,
            "Ridx": ridx_masked,
            "TECj": tec_j,
            "Rootj": root_j,
            "version": ver_j,
            "proofs": proofs
        }


        return {
            "proofs": proofs,
            "Rootj": root_j,
            "Indexj": index_j,
            "slist": slist,
            "version": ver_j
        }
    
    def process_a2(self, a1_message, blockchain):
        print("[CSk] Starting A2")

        pid_j = a1_message["PIDj"]
        m1 = a1_message["M1"]
        m2 = a1_message["M2"]
        m3 = a1_message["M3"]
        mac1 = a1_message["MAC1"]
        t1 = a1_message["T1"]

        if not self.verify_timestamp(t1):
            raise ValueError("A2 rejected: timestamp expired")

        user_record = self.user_auth_registry[pid_j]

        index_j = user_record["Indexj"]
        slist = user_record["slist"]
        tec_j = user_record["TECj"]
        ridx_masked = user_record["Ridx"]
        ver_j = user_record["version"]
        pid_k = user_record["PIDk"]

        # ECj = TECj XOR H(slist || PIDj)
        ec_user = self.xor_strings(
            tec_j,
            self.hash_data(f"{slist}{pid_j}")
        )

        # PID_DRt = M1 XOR H(PIDj || PIDk || ECj || T1)
        pid_drt = self.xor_strings(
            m1,
            self.hash_data(f"{pid_j}{pid_k}{ec_user}{t1}")
        )

        # x1 = M2 XOR H(PIDj || ECj || PID_DRt || T1)
        x1 = int(
            self.xor_strings(
                m2,
                self.hash_data(f"{pid_j}{ec_user}{pid_drt}{t1}")
            ),
            16
        )

        # pi_t = M3 XOR H(x1 || ECj || PID_DRt || T1)
        pi_t_hash = self.xor_strings(
            m3,
            self.hash_data(f"{x1}{ec_user}{pid_drt}{t1}")
        )

        # # Retrieve actual proof from server copy for simulation
        # h_leaf = self.hash_data(f"{pid_drt}{slist}")

        # proof = None
        # for leaf, stored_proof in user_record["proofs"].items():
        #     if leaf == h_leaf:
        #         proof = stored_proof
        #         break

        # if proof is None:
        #     raise ValueError("A2 rejected: Merkle proof not found")

        # connected_server.py

        h_leaf = self.hash_data(f"{pid_drt}{slist}")

        proof = user_record["proofs"].get(h_leaf)

        if proof is None:
            print("DEBUG pid_drt:", pid_drt)
            print("DEBUG slist:", slist)
            print("DEBUG h_leaf:", h_leaf)
            print("DEBUG proof keys:", list(user_record["proofs"].keys()))
            raise ValueError("A2 rejected: Merkle proof not found")

        proof_serialized = self.serialize_proof(proof)

        if self.hash_data(proof_serialized) != pi_t_hash:
            raise ValueError("A2 rejected: proof hash mismatch")

        # MAC1* = HMAC_x1(M1 || M2 || M3 || ECj || pi_t || T1 || verj)
        mac1_star = self.hmac_data(
            x1,
            f"{m1}{m2}{m3}{ec_user}{proof_serialized}{t1}{ver_j}"
        )

        if mac1_star != mac1:
            raise ValueError("A2 rejected: MAC1 mismatch")

        # ridx = Ridx XOR H(slist || ECj)
        ridx = int(
            self.xor_strings(
                ridx_masked,
                self.hash_data(f"{slist}{ec_user}")
            ),
            16
        )

        # Indexj = H(PIDj || verj || ridx)
        index_check = self.hash_data(f"{pid_j}{ver_j}{ridx}")

        if index_check != index_j:
            raise ValueError("A2 rejected: index mismatch")

        blockchain_record = blockchain.get_user_merkle_root(index_j)

        if blockchain_record is None:
            raise ValueError("A2 rejected: Merkle root not found on blockchain")

        root_j = blockchain_record["Rootj"]

        if not MerkleTree.verify_proof(h_leaf, proof, root_j):
            raise ValueError("A2 rejected: Merkle verification failed")

        # verj = verj + 1
        user_record["version"] = ver_j + 1

        # Generate x2 and T2
        x2 = self.generate_random_number()
        t2 = int(time.time())

        # Retrieve C_DRt
        c_drt = self.drone_commitments[pid_drt]

        # M4 = PIDj XOR H(PID_DRt || C_DRt || T2)
        m4 = self.xor_strings(
            pid_j,
            self.hash_data(f"{pid_drt}{c_drt}{t2}")
        )

        # M5 = x2 XOR H(PIDj || C_DRt || T2)
        m5 = self.xor_strings(
            hex(x2)[2:],
            self.hash_data(f"{pid_j}{c_drt}{t2}")
        )

        # M6 = x1 XOR H(x2 || C_DRt || PID_DRt || T2)
        m6 = self.xor_strings(
            hex(x1)[2:],
            self.hash_data(f"{x2}{c_drt}{pid_drt}{t2}")
        )

        # MAC2 = HMAC_x2(M4 || M5 || M6 || C_DRt || T2)

        mac2 = self.hmac_data(
            x2,
            f"{pid_drt}{pid_j}{c_drt}{x1}{t2}"
        )

        print("[CSk] A2 complete.")

        return {
            "M4": m4,
            "M5": m5,
            "M6": m6,
            "MAC2": mac2,
            "T2": t2
        }