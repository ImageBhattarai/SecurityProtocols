import hashlib
import json

from charm.toolbox.pairinggroup import pair

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class GroupUAV:
    def __init__(self, uav_id, public_params):
        self.ID_i = uav_id

        self.group = public_params["group"]
        self.ZR = public_params["ZR"]

        self.s_i = None
        self.h = public_params["h"]
        self.partial_i = None

        # Values received later from GCS
        self.Q_i = None
        self.R_i = None
        self.sk_ID_i = None
        self.GID = None
        self.rho_i = None
        self.d1 = None
        self.d2 = None
        self.partial_i = None
        self.SK_Ai = None

    def generate_registration_request(self):

        self.s_i = self.group.random(self.ZR)

        return {
            "ID_i": self.ID_i,
            "s_i": self.s_i
        }
    

    def receive_registration_response(self, response_msg):

        self.Q_i = response_msg["Q_i"]
        self.R_i = response_msg["R_i"]
        self.sk_ID_i = response_msg["sk_ID_i"]
        self.GID = response_msg["GID"]
        self.rho_i = response_msg["rho_i"]
        self.d1 = response_msg["d1"]
        self.d2 = response_msg["d2"]

        # partial_i = R_i^d1 * h^(Q_i*d2)
        term1 = self.R_i ** self.d1
        term2 = self.h ** (self.Q_i * self.d2)

        self.partial_i = term1 * term2

        # d1 and d2 are no longer needed after partial_i is computed
        self.d1 = None
        self.d2 = None

    def derive_key(self, gt_element):

        return hashlib.sha256(str(gt_element).encode()).digest()


    def decrypt(self, key, enc_msg):
        aes = AESGCM(key)

        plaintext = aes.decrypt(
            enc_msg["nonce"],
            enc_msg["ciphertext"],
            None
        )

        return json.loads(plaintext.decode())
    
    def inv_zr(self, value):
        value_int = int(value) % int(self.group.order())
        return self.group.init(self.ZR, pow(value_int, -1, int(self.group.order())))


    def xor_session_key(self, gt_element, zr_element):

        a = hashlib.sha256(str(gt_element).encode()).digest()
        b = hashlib.sha256(str(zr_element).encode()).digest()

        return bytes(x ^ y for x, y in zip(a, b))
    
    def process_authentication_request(self, M_B, max_delay=60):

        import time

        C1 = M_B["C1"]
        C2 = M_B["C2"]
        C_M = M_B["C_M"]
        T_Ai = M_B["T_Ai"]

        now = int(time.time())

        if abs(now - T_Ai) > max_delay:
            raise ValueError("Authentication request expired")

        #
        # h^rho_i
        #
        h_rho = self.h ** self.rho_i

        #
        # e(C1,h^rho_i)
        #
        # left = self.group.pair_prod(C1, h_rho)

        #
        # e(sk_ID_i,C2)
        #
        # right = self.group.pair_prod(self.sk_ID_i, C2)

        left = pair(C1, h_rho)
        right = pair(self.sk_ID_i, C2)

        #
        # exponent = GID / H(ID_i)
        #
        exponent = self.GID * self.inv_zr(self.Q_i)
        #
        # K
        #
        K = (left * right) ** exponent

        aes_key = self.derive_key(K)

        M_A = self.decrypt(aes_key, C_M)

        self.SK_Ai = self.xor_session_key(K, self.Q_i)

        T_IA = int(time.time())

        return {
            "partial_i": self.partial_i,
            "R_i": self.R_i,
            "Q_i": self.Q_i,
            "T_IA": T_IA
        }