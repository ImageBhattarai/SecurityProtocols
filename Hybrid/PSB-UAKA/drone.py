import hashlib
import secrets
import time
import hmac


class Drone:
    def __init__(self, drone_id):
        self.drone_id = drone_id

        self.pid_drone = None
        self.ri = None
        self.challenge_d0 = None
        self.tau_puf_d = None
        self.ec_drone = None

    # -------------------------
    # Helper Functions
    # -------------------------

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()

    def puf(self, challenge):

        return int(challenge) + 1

    def fuzzy_extractor_gen(self, puf_response):

        kd0 = self.hash_data(f"KEY_{puf_response}")
        tau_puf = self.hash_data(f"HELPER_{puf_response}_{secrets.token_hex(8)}")
        return kd0, tau_puf
    
    def xor_strings(self, str1, str2):
        max_len = max(len(str1), len(str2))
        result = int(str1, 16) ^ int(str2, 16)
        return hex(result)[2:].zfill(max_len)


    def fuzzy_extractor_rep(self, value, helper_data):
        return self.hash_data(f"KEY_{value}")


    def hmac_data(self, key, message):
        return hmac.new(
            str(key).encode(),
            str(message).encode(),
            hashlib.sha256
        ).hexdigest()


    def verify_timestamp(self, timestamp, allowed_window=300):
        return abs(int(time.time()) - timestamp) <= allowed_window

    def receive_registration_data(self, pid_drone, ri, challenge_d0):
        self.pid_drone = pid_drone
        self.ri = ri
        self.challenge_d0 = challenge_d0


    # -------------------------
    # DR2
    # -------------------------

    def complete_registration(self):

        # R0_D = PUF_D(ch0_D)
        r0_d = self.puf(self.challenge_d0)

        # (K0_D, tau_puf_D) = FE.Gen(R0_D)
        k0_d, tau_puf_d = self.fuzzy_extractor_gen(r0_d)

        # EC_DRi = H(ri || K0_D)
        ec_dri = self.hash_data(f"{self.ri}{k0_d}")

        # Store (PID_DRi, tau_puf_D) locally
        self.tau_puf_d = tau_puf_d
        self.ec_drone = ec_dri

        # C_DRi = H(EC_DRi)
        c_dri = self.hash_data(ec_dri)

        return c_dri
    


    def process_a3(self, a2_message):
        print(f"[Drone {self.drone_id}] Starting A3")

        m4 = a2_message["M4"]
        m5 = a2_message["M5"]
        m6 = a2_message["M6"]
        mac2 = a2_message["MAC2"]
        t2 = a2_message["T2"]

        if not self.verify_timestamp(t2):
            raise ValueError("A3 rejected: timestamp expired")

        # R0_D = PUF_D(ch0_D)
        r0_d = self.puf(self.challenge_d0)

        # K0_D = FE.Rep(R0_D, tau_puf_D)
        k0_d = self.fuzzy_extractor_rep(
            r0_d,
            self.tau_puf_d
        )

        # EC_DRt = H(ri || K0_D)
        ec_drt = self.hash_data(f"{self.ri}{k0_d}")

        # C_DRt = H(EC_DRt)
        c_drt = self.hash_data(ec_drt)

        # PIDj = M4 XOR H(PID_DRt || C_DRt || T2)
        pid_j = self.xor_strings(
            m4,
            self.hash_data(f"{self.pid_drone}{c_drt}{t2}")
        )

        # x2 = M5 XOR H(PIDj || C_DRt || T2)
        x2 = int(
            self.xor_strings(
                m5,
                self.hash_data(f"{pid_j}{c_drt}{t2}")
            ),
            16
        )

        # x1 = M6 XOR H(x2 || C_DRt || PID_DRt || T2)
        x1 = int(
            self.xor_strings(
                m6,
                self.hash_data(f"{x2}{c_drt}{self.pid_drone}{t2}")
            ),
            16
        )

        # MAC2* = HMAC_x2(M4 || M5 || M6 || C_DRt || T2)
        
        mac2_star = self.hmac_data(
            x2,
            f"{self.pid_drone}{pid_j}{c_drt}{x1}{t2}"
        )

        if mac2_star != mac2:
            raise ValueError("A3 rejected: MAC2 mismatch")

        t3 = int(time.time())

        # SK_DRt-Uj = H(PID_DRt || PIDj || x1 || x2 || T3)
        session_key = self.hash_data(
            f"{self.pid_drone}{pid_j}{x1}{x2}{t3}"
        )

        # M7 = x2 XOR H(PID_DRt || x1 || T3)
        m7 = self.xor_strings(
            hex(x2)[2:],
            self.hash_data(f"{self.pid_drone}{x1}{t3}")
        )

        # MAC3 = HMAC_SK(x1 || x2 || M7 || T3)
        mac3 = self.hmac_data(
            session_key,
            f"{x1}{x2}{m7}{t3}"
        )

        self.session_key = session_key

        print(f"[Drone {self.drone_id}] A3 complete.")

        return {
            "M7": m7,
            "MAC3": mac3,
            "T3": t3
        }