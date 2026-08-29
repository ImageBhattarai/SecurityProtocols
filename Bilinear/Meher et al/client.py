import hashlib
import json
import base64
import time
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class Client:
    def __init__(self, cid, public_params):

        self.cid = cid

        # Public system parameters
        self.group = public_params["group"]
        self.G1 = public_params["G1"]
        self.ZR = public_params["ZR"]
        self.q = public_params["q"]
        self.P = public_params["P"]
        self.g = public_params["g"]
        self.Q_NM = public_params["Q_NM"]
        self.r = public_params["r"]
        self.curve_name = public_params["curve_name"]
        self.curve_desc = public_params["curve_desc"]

        # Confidential registration values
        self.r_c = None
        self.right_c = None

        # Client-side private/public materials needed later
        self.Q_ID = None
        self.q_AP = None
        self.Q_AP = None

        # Session-side state
        self.last_x_c = None
        self.last_k1 = None
        self.last_k2 = None
        self.last_K = None
        self.last_U = None
        self.last_t1 = None
        self.last_SK_C = None

    def h(self, value):
        digest = hashlib.sha256(str(value).encode()).hexdigest()
        return self.group.init(self.ZR, int(digest, 16))

    def h1(self, value):
        return self.group.hash(str(value), self.G1)

    def send_identity(self):
        return self.cid

    def receive_registration_data(self, r_c, right_c):
        self.r_c = r_c
        self.right_c = right_c

    def get_public_info(self):
        return {
            "Cid": self.cid,
            "curve_name": self.curve_name,
            "q": self.q,
            "Q_NM": self.Q_NM
        }

    def get_private_state(self):
        return {
            "Cid": self.cid,
            "right_c": self.right_c,
            "r_c": self.r_c,
            "Q_ID": self.Q_ID
        }
    
    def hash_to_key(self, *values):

        material = "|".join(str(v) for v in values).encode()
        return hashlib.sha256(material).digest()

    def encrypt_with_key(self, key_bytes, payload_dict):

        aesgcm = AESGCM(key_bytes)

        # AES-GCM standard nonce size = 12 bytes
        nonce = os.urandom(12)

        plaintext = json.dumps(payload_dict, default=str).encode()
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)

        return {
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode()
        }
    
    def receive_registration_data(self, r_c, right_c, q_id=None):
        self.r_c = r_c
        self.right_c = right_c
        self.Q_ID = q_id
    
    def set_ap_public_keys(self, q_ap, q_ap_big):

        self.q_AP = q_ap
        self.Q_AP = q_ap_big

    def generate_authentication_message_1(self):

        if self.r_c is None or self.right_c is None:
            raise ValueError("Client registration values are missing")

        if self.Q_ID is None:
            raise ValueError("Client private/public registration key Q_ID is missing")

        if self.q_AP is None or self.Q_AP is None:
            raise ValueError("AP public keys are missing")

        # x_c ∈ Zq*
        x_c = self.group.random(self.ZR)

        exp_value = x_c + self.r_c

        # k1 = g^(x_c + r_c)
        k1 = self.g ** exp_value

        # k2 = q_AP^(x_c + r_c)
        k2 = self.q_AP ** exp_value

        # K = h(k1, k2) -> derive AES key bytes
        K = self.hash_to_key(k1, k2)

        # Group-consistent implementation for U
        U = (self.Q_AP * self.Q_ID) ** x_c

        # timestamp
        t1 = int(time.time())

        # W = E_K(U, Cid, right_c, r_c, t1)
        payload = {
            "U": str(U),
            "Cid": self.cid,
            "right_c": str(self.right_c),
            "r_c": str(self.r_c),
            "t1": t1
        }

        W = self.encrypt_with_key(K, payload)

        # Save session state for later AP-response verification
        self.last_x_c = x_c
        self.last_k1 = k1
        self.last_k2 = k2
        self.last_K = K
        self.last_U = U
        self.last_t1 = t1

        return {
            "x_c": x_c,
            "k1": k1,
            "k2": k2,
            "K": K,
            "U": U,
            "W": W,
            "t1": t1,
            "message_to_ap": {
                "W": W,
                "k1": k1,
                "t1": t1
            }
        }
    
    def process_ap_message_2(self, message):


        if self.last_K is None or self.last_k2 is None:
            raise ValueError("Client session state missing")

        if self.right_c is None:
            raise ValueError("Client right_c missing")

        v = message["v"]
        Auth_AP = message["Auth_AP"]
        t2 = message["t2"]

        # Verify AP authentication
        expected_auth_ap_material = f"{self.last_K.hex()}|{v}|{self.cid}|{self.right_c}|{t2}"
        expected_Auth_AP = hashlib.sha256(expected_auth_ap_material.encode()).hexdigest()

        if Auth_AP != expected_Auth_AP:
            raise ValueError("Client verification failed (Auth_AP mismatch)")

        # Step 7 session key
        session_component = self.last_k2 * v
        SK_C = hashlib.sha256((self.last_K.hex() + "|" + str(session_component)).encode()).hexdigest()

        auth_c_material = f"{SK_C}|{self.cid}|{self.right_c}|{self.last_K.hex()}|{self.last_t1}|{t2}"
        Auth_C = hashlib.sha256(auth_c_material.encode()).hexdigest()

        self.last_SK_C = SK_C

        return {
            "Auth_C": Auth_C
        }