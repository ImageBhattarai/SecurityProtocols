import hashlib
import json
import base64
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class ApplicationProvider:
    def __init__(self, apid, public_params):

        self.apid = apid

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

        # AP confidential / assigned values
        self.y_AP = None

        # Public keys published by NM
        self.q_AP = None
        self.Q_AP = None

        # Session-side state
        self.last_K = None
        self.last_SK_AP = None
        self.last_cid = None
        self.last_right_c = None
        self.last_t1 = None
        self.last_t2 = None

    def h(self, value):
        digest = hashlib.sha256(str(value).encode()).hexdigest()
        return self.group.init(self.ZR, int(digest, 16))

    def hash_to_key(self, *values):
        material = "|".join(str(v) for v in values).encode()
        return hashlib.sha256(material).digest()
    
    def decrypt_with_key(self, key_bytes, encrypted_payload):

        aesgcm = AESGCM(key_bytes)

        nonce = base64.b64decode(encrypted_payload["nonce"])
        ciphertext = base64.b64decode(encrypted_payload["ciphertext"])

        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return json.loads(plaintext.decode())

    def h1(self, value):
        return self.group.hash(str(value), self.G1)

    def send_identity(self):

        return self.apid

    def receive_registration_data(self, y_ap):

        self.y_AP = y_ap

    def set_published_public_keys(self, q_ap, q_ap_big):

        self.q_AP = q_ap
        self.Q_AP = q_ap_big

    def get_public_info(self):
        return {
            "APid": self.apid,
            "curve_name": self.curve_name,
            "q": self.q,
            "Q_NM": self.Q_NM,
            "q_AP": self.q_AP,
            "Q_AP": self.Q_AP
        }

    def get_private_state(self):
        return {
            "APid": self.apid,
            "y_AP": self.y_AP
        }
    
    def authenticate_client_message_1(self, message):


        if self.y_AP is None:
            raise ValueError("AP secret y_AP missing")

        if self.q_AP is None or self.Q_AP is None:
            raise ValueError("AP public keys missing")

        W = message["W"]
        k1 = message["k1"]
        t1 = message["t1"]

        # Step 4
        k2 = k1 ** self.y_AP
        K = self.hash_to_key(k1, k2)

        # Step 5
        # If decrypt fails, AESGCM will raise automatically
        decrypted = self.decrypt_with_key(K, W)

        required_fields = ["U", "Cid", "right_c", "r_c", "t1"]
        for field in required_fields:
            if field not in decrypted:
                raise ValueError(f"AP verification failed: missing field '{field}' in W")

        U = decrypted["U"]
        cid = decrypted["Cid"]
        right_c = decrypted["right_c"]
        r_c = decrypted["r_c"]
        decrypted_t1 = decrypted["t1"]

        if decrypted_t1 != t1:
            raise ValueError("AP verification failed: t1 mismatch")

        sid_input = f"{cid}|{right_c}"
        S_ID = self.h1(sid_input)

 
        P1 = "verified_via_successful_decryption"
        P2 = "verified_via_successful_decryption"

        # Step 6
        z = self.group.random(self.ZR)

        v = k1 ** z

        session_component = k1 ** (self.y_AP + z)
        SK_AP = hashlib.sha256((K.hex() + "|" + str(session_component)).encode()).hexdigest()

        t2 = int(time.time())

        auth_ap_material = f"{K.hex()}|{v}|{cid}|{right_c}|{t2}"
        Auth_AP = hashlib.sha256(auth_ap_material.encode()).hexdigest()

        self.last_K = K
        self.last_SK_AP = SK_AP
        self.last_cid = cid
        self.last_right_c = right_c
        self.last_t1 = t1
        self.last_t2 = t2

        return {
            "v": v,
            "Auth_AP": Auth_AP,
            "t2": t2,
            "k2": k2,
            "K": K,
            "S_ID": S_ID,
            "P1": P1,
            "P2": P2
        }
    
    def verify_client_final_auth(self, message):
    
        if self.last_SK_AP is None or self.last_K is None:
            raise ValueError("AP session state is missing")

        if self.last_cid is None or self.last_right_c is None:
            raise ValueError("AP stored client context is missing")

        if self.last_t1 is None or self.last_t2 is None:
            raise ValueError("AP timestamps are missing")

        auth_c = message["Auth_C"]

        expected_auth_c_material = (
            f"{self.last_SK_AP}|{self.last_cid}|{self.last_right_c}|"
            f"{self.last_K.hex()}|{self.last_t1}|{self.last_t2}"
        )
        expected_Auth_C = hashlib.sha256(expected_auth_c_material.encode()).hexdigest()

        if auth_c != expected_Auth_C:
            return {
                "authenticated": False,
                "reason": "Invalid Auth_C"
            }

        return {
            "authenticated": True,
            "session_key": self.last_SK_AP
        }