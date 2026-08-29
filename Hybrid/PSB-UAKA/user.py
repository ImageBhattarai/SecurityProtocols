# user.py

import hashlib
import secrets
import time
import hmac
import json


class User:
    def __init__(self, user_id):
        self.user_id = user_id

        self.pid_user = None
        self.challenge_0 = None

        self.rj = None
        self.rj_masked = None
        self.sigma_bio = None
        self.tau_bio = None
        self.tau_puf = None
        self.hpw = None
        self.verifier = None
        self.ec_user = None
        self.allow_list = []

        self.pid_k = None
        self.slist = None
        self.version = 1
        self.proofs = {}

    # -------------------------
    # Helper Functions
    # -------------------------

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()

    # def xor_strings(self, str1, str2):
    #     return hex(int(str1, 16) ^ int(str2, 16))[2:]

    def xor_strings(self, str1, str2):
        max_len = max(len(str1), len(str2))
        result = int(str1, 16) ^ int(str2, 16)
        return hex(result)[2:].zfill(max_len)


    def generate_random_number(self):
        return secrets.randbelow(10**9)

    def fuzzy_extractor_gen(self, value):
        secret = self.hash_data(f"KEY_{value}")
        helper_data = self.hash_data(f"HELPER_{value}_{secrets.token_hex(8)}")
        return secret, helper_data

    def puf(self, challenge):
        return int(challenge) + 1
    
    def verify_timestamp(self, timestamp, allowed_window=300):
        return abs(int(time.time()) - timestamp) <= allowed_window

    # -------------------------
    # UR1 receive data from CSk
    # -------------------------

    def receive_registration_data(self, user_id, pid_user, pid_k, challenge_0):
        self.user_id = user_id
        self.pid_user = pid_user
        self.pid_k = pid_k
        self.challenge_0 = challenge_0

    

    def fuzzy_extractor_rep(self, value, helper_data):
        return self.hash_data(f"KEY_{value}")

    def serialize_proof(self, proof):
        return json.dumps(proof, sort_keys=True)

    def hmac_data(self, key, message):
        return hmac.new(
            str(key).encode(),
            str(message).encode(),
            hashlib.sha256
        ).hexdigest()


    # -------------------------
    # UR2
    # -------------------------

    def complete_registration_ur2(self, password, biometric_sample, allow_list):

        # (sigma_bio, tau_bio) = Gen(BIOj)
        sigma_bio, tau_bio = self.fuzzy_extractor_gen(biometric_sample)

        # rj ∈ Z*p
        rj = self.generate_random_number()

        # Rj = rj XOR H(IDj || PWj || sigma_bio)
        hash_value = self.hash_data(f"{self.user_id}{password}{sigma_bio}")
        rj_hex = hex(rj)[2:]
        rj_masked = self.xor_strings(rj_hex, hash_value)

        # HPWj = H(PWj || rj || sigma_bio)
        hpw = self.hash_data(f"{password}{rj}{sigma_bio}")

        # R0 = PUF_U(ch0)
        r0 = self.puf(self.challenge_0)

        # (K0_U, tau_puf) = FE.Gen(R0)
        k0_u, tau_puf = self.fuzzy_extractor_gen(r0)

        # V = H(HPWj || sigma_bio || K0_U)
        verifier = self.hash_data(f"{hpw}{sigma_bio}{k0_u}")

        # ECj = H(K0_U || rj)
        ec_user = self.hash_data(f"{k0_u}{rj}")

        self.rj = rj
        self.rj_masked = rj_masked
        self.sigma_bio = sigma_bio
        self.tau_bio = tau_bio
        self.tau_puf = tau_puf
        self.hpw = hpw
        self.verifier = verifier
        self.ec_user = ec_user
        self.allow_list = allow_list


        return {
            "ECj": ec_user,
            "AllowListU": allow_list
        }
    
    def store_registration_ur4(self, proofs, slist, version):
        self.proofs = proofs
        self.slist = slist
        self.version = version

        print(f"[User {self.user_id}] UR4 complete. Proofs stored locally.")

    

    def login_a1(self, password, biometric_sample, target_drone_pid):
        print(f"[User {self.user_id}] Starting A1")

        # sigma_bio = Rep(BIOj, tau_bio)
        sigma_bio = self.fuzzy_extractor_rep(
            biometric_sample,
            self.tau_bio
        )

        # rj = Rj XOR H(IDj || PWj || sigma_bio)
        rj_hash = self.hash_data(
            f"{self.user_id}{password}{sigma_bio}"
        )

        rj = int(
            self.xor_strings(self.rj_masked, rj_hash),
            16
        )

        # HPWj* = H(PWj || rj || sigma_bio)
        hpw_star = self.hash_data(
            f"{password}{rj}{sigma_bio}"
        )

        if hpw_star != self.hpw:
            raise ValueError("Login rejected: invalid password")

        # R0* = PUF_U(ch0)
        r0_star = self.puf(self.challenge_0)

        # K0_U' = FE.Rep(R0*, tau_puf)
        k0_u_prime = self.fuzzy_extractor_rep(
            r0_star,
            self.tau_puf
        )

        # Vj* = H(HPWj* || sigma_bio || K0_U')
        verifier_star = self.hash_data(
            f"{hpw_star}{sigma_bio}{k0_u_prime}"
        )

        if verifier_star != self.verifier:
            raise ValueError("Session discarded: verifier mismatch")

        # ECj = H(K0_U' || rj)
        ec_user = self.hash_data(
            f"{k0_u_prime}{rj}"
        )

        # fresh random x1
        x1 = self.generate_random_number()

        # timestamp T1
        t1 = int(time.time())

        # retrieve proof pi_t
        target_leaf = self.hash_data(
            f"{target_drone_pid}{self.slist}"
        )

        if target_leaf not in self.proofs:
            raise ValueError("Target drone proof not found")

        pi_t = self.proofs[target_leaf]
        pi_t_serialized = self.serialize_proof(pi_t)
        pi_t_hash = self.hash_data(pi_t_serialized)

        # M1 = PID_DRt XOR H(PIDj || PIDk || ECj || T1)
        m1 = self.xor_strings(
            target_drone_pid,
            self.hash_data(f"{self.pid_user}{self.pid_k}{ec_user}{t1}")
        )

        # M2 = x1 XOR H(PIDj || ECj || PID_DRt || T1)
        m2 = self.xor_strings(
            hex(x1)[2:],
            self.hash_data(f"{self.pid_user}{ec_user}{target_drone_pid}{t1}")
        )

        # M3 = pi_t XOR H(x1 || ECj || PID_DRt || T1)
        # Since pi_t is a proof object, we hash it first for simulation.
        m3 = self.xor_strings(
            pi_t_hash,
            self.hash_data(f"{x1}{ec_user}{target_drone_pid}{t1}")
        )

        # MAC1 = HMAC_x1(M1 || M2 || M3 || ECj || pi_t || T1 || verj)
        mac1 = self.hmac_data(
            x1,
            f"{m1}{m2}{m3}{ec_user}{pi_t_serialized}{t1}{self.version}"
        )

        print(f"[User {self.user_id}] A1 complete.")

        return {
            "PIDj": self.pid_user,
            "M1": m1,
            "M2": m2,
            "M3": m3,
            "MAC1": mac1,
            "T1": t1,
            "x1": x1
        }
    

    def process_a4(
        self,
        a3_message,
        target_drone_pid,
        x1
    ):
        print(f"[User {self.user_id}] Starting A4")

        m7 = a3_message["M7"]
        mac3 = a3_message["MAC3"]
        t3 = a3_message["T3"]

        if not self.verify_timestamp(t3):
            raise ValueError("A4 rejected: timestamp expired")

        # x2 = M7 XOR H(PID_DRt || x1 || T3)
        x2 = int(
            self.xor_strings(
                m7,
                self.hash_data(
                    f"{target_drone_pid}{x1}{t3}"
                )
            ),
            16
        )

        # SK_DRt-Uj = H(PID_DRt || PIDj || x1 || x2 || T3)
        session_key = self.hash_data(
            f"{target_drone_pid}"
            f"{self.pid_user}"
            f"{x1}"
            f"{x2}"
            f"{t3}"
        )

        # MAC3* = HMAC_SK(x1 || x2 || M7 || T3)
        mac3_star = self.hmac_data(
            session_key,
            f"{x1}{x2}{m7}{t3}"
        )

        if mac3_star != mac3:
            raise ValueError(
                "A4 rejected: MAC3 mismatch"
            )

        self.session_key = session_key

        # Ephemeral values erased
        x1 = None
        x2 = None

        print(
            f"[User {self.user_id}] "
            f"A4 complete. Session established."
        )

        return session_key