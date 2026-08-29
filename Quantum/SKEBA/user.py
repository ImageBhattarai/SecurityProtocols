import hashlib
import random
from typing import Dict, Any
import json
import time
import base64

class User:
    def __init__(self, q: int):
        self.q = q

        self.IDi = None
        self.PWDi = None
        self.ri = None
        self.beta_i = None

        # values derived during smart-card initialization
        self.gamma_i = None
        self.lambda_i = None
        self.eta_i = None
        self.zeta_i = None
        self.login_state = {}
        self.ri_hex = None
        self.pk = None
        self.current_login_request = {}

        # smart card storage
        self.smart_card = {}
        self.current_access_control = {}

    def _int_to_fixed_hex(self, value: int, width: int = 64) -> str:
        return f"{value:0{width}x}"

    def _hash_h1(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha256(joined.encode()).hexdigest()

    def _hash_h2(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha512(joined.encode()).hexdigest()

    def _hash_h3(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha256(("H3::" + joined).encode()).hexdigest()

    def _random_mod_q(self) -> int:
        return random.randrange(self.q)

    def _xor_hex_strings(self, hex1: str, hex2: str) -> str:
        x = int(hex1, 16) ^ int(hex2, 16)
        width = max(len(hex1), len(hex2))
        return f"{x:0{width}x}"

    def _xor_hex_with_int(self, hex_value: str, int_value: int) -> str:
        x = int(hex_value, 16) ^ int_value
        return f"{x:0{len(hex_value)}x}"
    
    def _xor_bytes(self, data: bytes, key_stream: bytes) -> bytes:
        return bytes(b ^ key_stream[i % len(key_stream)] for i, b in enumerate(data))

    def _encrypt_with_pk(self, plaintext: str, pk) -> str:
        """
        Mock public-key encryption for protocol simulation.
        Reversible later by the server using the same pk embedded in sk.
        """
        key_stream = hashlib.sha256(str(pk).encode()).digest()
        cipher_bytes = self._xor_bytes(plaintext.encode(), key_stream)
        return base64.b64encode(cipher_bytes).decode()

    def _derive_common_session_key(self, pk, plaintext: str) -> str:

        return self._hash_h1("SESSION_KEY", pk, plaintext)
    
    def _xor_hash_with_b64text(self, b64_ciphertext: str, hash_hex: str) -> str:
        cipher_bytes = base64.b64decode(b64_ciphertext.encode())
        key_bytes = bytes.fromhex(hash_hex)
        plain_bytes = bytes(
            cipher_bytes[i] ^ key_bytes[i % len(key_bytes)]
            for i in range(len(cipher_bytes))
        )
        return plain_bytes.decode()

    def start_registration(self, user_id: str, password: str) -> Dict[str, Any]:
        self.IDi = user_id
        self.PWDi = password
        self.ri = self._random_mod_q()
        self.ri_hex = self._int_to_fixed_hex(self.ri)

        self.beta_i = self._hash_h1(self.ri_hex, self.IDi, self.PWDi)

        return {
            "IDi": self.IDi,
            "beta_i": self.beta_i
        }

    def receive_smart_card(self, smart_card_data: Dict[str, Any]) -> None:
        self.lambda_i = smart_card_data["lambda_i"]
        self.pk = smart_card_data["pk"]

        h1_ri_id_pwd = self._hash_h1(self.ri_hex, self.IDi, self.PWDi)
        h1_id_pwd = self._hash_h1(self.IDi, self.PWDi)
        h3_value = self._hash_h3(self.IDi, self.PWDi)

        self.gamma_i = self._xor_hex_strings(self.lambda_i, h1_ri_id_pwd)
        self.eta_i = self._xor_hex_strings(h1_id_pwd, self.ri_hex)
        self.zeta_i = self._hash_h2(h3_value, self.ri_hex, self.gamma_i)

        self.smart_card = {
            "lambda_i": self.lambda_i,
            "eta_i": self.eta_i,
            "zeta_i": self.zeta_i,
            "pk": self.pk
        }

    def debug_print_registration_start(self) -> None:
        print("=== User Registration Start ===")
        print(f"IDi = {self.IDi}")
        print(f"PWDi = {self.PWDi}")
        print(f"ri = {self.ri}")
        print(f"beta_i = {self.beta_i}")

    def debug_print_smart_card(self) -> None:
        print("\n=== User Smart Card Final Storage ===")
        print(f"lambda_i = {self.lambda_i}")
        print(f"gamma_i = {self.gamma_i}")
        print(f"eta_i = {self.eta_i}")
        print(f"zeta_i = {self.zeta_i}")
        print(f"pk = {self.pk}")


    def debug_print_login_step_1(self) -> None:
        print("\n=== Login Step 1 ===")
        print(f"ri_hex = {self.ri_hex}")
        print(f"r_i_prime = {self.login_state.get('r_i_prime')}")
        print(f"gamma_i_prime = {self.login_state.get('gamma_i_prime')}")
        print(f"zeta_i_prime = {self.login_state.get('zeta_i_prime')}")
    
    def debug_print_login_step_4(self) -> None:
        print("\n=== User Login Step 4 ===")
        print(f"v = {self.login_state.get('v')}")
        print(f"expected_v = {self.login_state.get('expected_v')}")
        print(f"server_authenticated = {self.login_state.get('server_authenticated')}")

        
    def login_step_1(self, input_id: str, input_password: str) -> bool:
        if not self.smart_card:
            raise ValueError("Smart card data is not initialized.")

        lambda_i = self.smart_card["lambda_i"]
        eta_i = self.smart_card["eta_i"]
        zeta_i = self.smart_card["zeta_i"]

        h1_id_pwd = self._hash_h1(input_id, input_password)
        r_i_prime = self._xor_hex_strings(h1_id_pwd, eta_i)

        h1_r_id_pwd = self._hash_h1(r_i_prime, input_id, input_password)
        gamma_i_prime = self._xor_hex_strings(lambda_i, h1_r_id_pwd)

        h3_id_pwd = self._hash_h3(input_id, input_password)
        zeta_i_prime = self._hash_h2(h3_id_pwd, r_i_prime, gamma_i_prime)

        login_ok = (zeta_i == zeta_i_prime)

        if login_ok:
            self.IDi = input_id
            self.PWDi = input_password
            self.gamma_i = gamma_i_prime
            self.ri_hex = r_i_prime
            self.ri = int(r_i_prime, 16)
            self.login_state = {
                "r_i_prime": r_i_prime,
                "gamma_i_prime": gamma_i_prime,
                "zeta_i_prime": zeta_i_prime,
            }

        return login_ok
    
    def debug_print_login_step_2(self) -> None:
        print("\n=== Login Step 2 ===")
        print(f"T1 = {self.current_login_request.get('T1')}")
        print(f"rt = {self.current_login_request.get('rt')}")
        print(f"m = {self.current_login_request.get('m')}")
        print(f"ct = {self.current_login_request.get('ct')}")
        print(f"K = {self.current_login_request.get('K')}")
    
    def login_step_2(self) -> dict:
        """
        Login phase step 2:
        - take timestamp T1
        - choose random rt in Zq
        - form m = (IDi || T1 || rt)
        - encrypt m using pk
        - compute common session key K
        - send {ct} to server
        """
        if not self.login_state:
            raise ValueError("Login step 1 must succeed before login step 2.")

        if "pk" not in self.smart_card:
            raise ValueError("Smart card does not contain pk.")

        T1 = int(time.time())
        rt = self._random_mod_q()

        message_obj = {
            "IDi": self.IDi,
            "T1": T1,
            "rt": rt,
        }
        plaintext = json.dumps(message_obj, sort_keys=True)

        pk = self.smart_card["pk"]
        ct = self._encrypt_with_pk(plaintext, pk)
        K = self._derive_common_session_key(pk, plaintext)

        self.current_login_request = {
            "T1": T1,
            "rt": rt,
            "m": plaintext,
            "ct": ct,
            "K": K,
        }

        return {"ct": ct}
    

    def login_step_4(self, server_response: Dict[str, Any]) -> bool:
        """
        Login phase step 4:
        user checks whether
        v == H1(K || gamma_i || T1 || rt)
        """
        if server_response.get("status") != "ok":
            return False

        if not self.current_login_request:
            raise ValueError("Login step 2 data is missing.")

        v = server_response["v"]
        K = self.current_login_request["K"]
        T1 = self.current_login_request["T1"]
        rt = self.current_login_request["rt"]
        gamma_i = self.gamma_i

        expected_v = self._hash_h1(K, gamma_i, T1, rt)
        login_ok = (v == expected_v)

        if login_ok:
            self.login_state["server_authenticated"] = True
            self.login_state["v"] = v
            self.login_state["expected_v"] = expected_v

        return login_ok
    
    def debug_print_access_control_step_2(self) -> None:
        print("\n=== Access Control Step 2 ===")
        print(f"ID_i_prime = {self.current_access_control.get('ID_i_prime')}")
        print(f"ID_it = {self.current_access_control.get('ID_it')}")
        print(f"T3 = {self.current_access_control.get('T3')}")
        print(f"T4 = {self.current_access_control.get('T4')}")
        print(f"W = {self.current_access_control.get('W')}")
        print(f"expected_W = {self.current_access_control.get('expected_W')}")
        print(f"pi = {self.current_access_control.get('pi')}")
        print(f"Kt = {self.current_access_control.get('Kt')}")
    
    def process_access_control_step_2(self, user_message: Dict[str, Any]) -> Dict[str, Any]:

        if not self.current_login_request:
            raise ValueError("Login phase must complete before access control phase.")

        if "K" not in self.current_login_request:
            raise ValueError("Common session key K is missing from login state.")

        R = user_message["R"]
        W = user_message["W"]

        K = self.current_login_request["K"]
        theta = self._hash_h2(self.IDi, K)

        recovered_text = self._xor_hash_with_b64text(R, theta)
        recovered_obj = json.loads(recovered_text)

        recovered_id = recovered_obj["IDi"]
        ID_it = recovered_obj["ID_it"]
        T3 = recovered_obj["T3"]
        T4 = int(time.time())

        expected_W = self._hash_h1(self.IDi, ID_it, T3)

        if W != expected_W:
            return {"status": "error", "reason": "integrity_check_failed"}

        if abs(T4 - T3) > 60:
            return {"status": "error", "reason": "timestamp_invalid"}

        if recovered_id != self.IDi:
            return {"status": "error", "reason": "identity_mismatch"}

        pi = self._hash_h1(ID_it, T4)
        Kt = self._hash_h1(ID_it, K, T3)

        self.current_access_control = {
            "ID_i_prime": recovered_id,
            "ID_it": ID_it,
            "T3": T3,
            "T4": T4,
            "W": W,
            "expected_W": expected_W,
            "pi": pi,
            "Kt": Kt,
        }

        return {
            "status": "ok",
            "device_message": {
                "pi": pi,
                "T4": T4,
            },
        }