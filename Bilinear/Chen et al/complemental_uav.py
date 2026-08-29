import hashlib
import json
import os


from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from charm.toolbox.pairinggroup import pair
import time

class ComplementalUAV:
    def __init__(self, uav_id, public_params):
        self.ID_A = uav_id

        self.group = public_params["group"]
        self.G2 = public_params["G2"]
        self.ZR = public_params["ZR"]
        self.h = public_params["h"]

        # Values received from GCS
        self.Q_A = None
        self.U = None
        self.ID_GCS = None

        # Stored credentials
        self.V1 = None
        self.V2 = None
        self.w = public_params["w"]
        self.v = public_params["v"]

        self.k = None
        self.C1 = None
        self.C2 = None
        self.K = None
        self.C_M = None
        self.T_Ai = None
        self.session_keys = {}

    def xor_session_key(self, gt_element, zr_element):

        a = hashlib.sha256(str(gt_element).encode()).digest()
        b = hashlib.sha256(str(zr_element).encode()).digest()

        return bytes(x ^ y for x, y in zip(a, b))

    def generate_registration_request(self):

        return {
            "ID_A": self.ID_A
        }

    def receive_registration_response(self, response):

        self.Q_A = response["Q_A"]
        self.U = response["U"]
        self.ID_GCS = response["ID_GCS"]

        d1 = response["d1"]
        d2 = response["d2"]

        self.V1 = self.h ** d1
        self.V2 = self.h ** d2

    def derive_key(self, gt_element):

        digest = hashlib.sha256(str(gt_element).encode()).digest()
        return digest


    def encrypt(self, key, plaintext):
        """
        AES-GCM encryption.
        """
        aes = AESGCM(key)

        nonce = os.urandom(12)

        ciphertext = aes.encrypt(
            nonce,
            json.dumps(plaintext).encode(),
            None
        )

        return {
            "nonce": nonce,
            "ciphertext": ciphertext
        }
    
    def generate_authentication_request(self):

        import time

        self.k = self.group.random(self.ZR)

        #
        # C1 = w^{-k}
        #
        minus_k = -self.k
        self.C1 = self.w ** minus_k

        #
        # C2 = U^k
        #
        self.C2 = self.U ** self.k

        #
        # K = v^k
        #
        self.K = self.v ** self.k

        aes_key = self.derive_key(self.K)

        M_A = {
            "Q_A": str(self.Q_A),
            "ID_GCS": self.ID_GCS
        }

        self.C_M = self.encrypt(aes_key, M_A)

        self.T_Ai = int(time.time())

        return {
            "C1": self.C1,
            "C2": self.C2,
            "C_M": self.C_M,
            "T_Ai": self.T_Ai
        }
    
    def process_group_responses(self, responses, max_delay=60):

        if len(responses) == 0:
            raise ValueError("No UAV responses received")

        now = int(time.time())


        for response in responses:
            if abs(now - response["T_IA"]) > max_delay:
                raise ValueError("Group UAV response expired")

        partial_sum = responses[0]["partial_i"]
        R_sum = responses[0]["R_i"]
        Q_sum = responses[0]["Q_i"]

        for response in responses[1:]:
            partial_sum += response["partial_i"]
            R_sum += response["R_i"]
            Q_sum += response["Q_i"]

        #
        # Batch verification
        #

        left = pair(partial_sum, self.h)

        right = (
            pair(R_sum, self.V1) *
            pair(self.h ** Q_sum, self.V2)
        )

        if left != right:
            raise ValueError("Batch authentication failed")

        #
        # Store session key with every UAV
        #

        self.session_keys = {}

        for response in responses:
            SK_Ai = self.xor_session_key(self.K, response["Q_i"])
            self.session_keys[str(response["Q_i"])] = SK_Ai

        return {
            "authenticated": True,
            "verified_uavs": len(responses)
        }