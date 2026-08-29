import hashlib
import random
from typing import List, Dict, Any

import json
import time
import base64
import secrets

class Server:
    def __init__(self, eq: int = 13, ep: int = 10, n: int = 4, l: int = 3):
        self.eq = eq
        self.ep = ep
        self.q = 2 ** eq
        self.p = 2 ** ep
        self.n = n
        self.l = l
        self.delta_t = 60
        self.current_login_session = {}

        self.Rq = f"Z_{self.q}[X]/(X^{self.n} + 1)"
        self.seedA = None
        self.A = None
        self.h = None
        self.b = None
        self.pk = None

        self.z = None
        self.pkh = None
        self.s = None
        self.sk = None

        self.delta = None
        self.current_access_control = {}
        self.device_message = {}
        

        # registration-side server secret / database
        self.rs = None
        self.user_db = {}

    def _hash_bytes(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _hash_object(self, obj: Any) -> str:
        return self._hash_bytes(str(obj).encode())

    def _hash_h1(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha256(joined.encode()).hexdigest()

    def _random_256_bit_seed(self) -> str:
        return ''.join(random.choice('01') for _ in range(256))

    def _sample_polynomial(self) -> List[int]:
        return [random.choice([-1, 0, 1]) % self.q for _ in range(self.n)]

    def _sample_vector(self) -> List[List[int]]:
        return [self._sample_polynomial() for _ in range(self.l)]

    def _generate_matrix_from_seed(self, seed: str) -> List[List[List[int]]]:
        rng = random.Random(int(hashlib.sha256(seed.encode()).hexdigest(), 16))
        matrix = []
        for _ in range(self.l):
            row = []
            for _ in range(self.l):
                poly = [rng.randrange(self.q) for _ in range(self.n)]
                row.append(poly)
            matrix.append(row)
        return matrix

    def _constant_h_vector(self) -> List[List[int]]:
        constant_value = 2 ** (self.eq - self.ep - 1)
        return [[constant_value for _ in range(self.n)] for _ in range(self.l)]

    def _poly_add_mod_q(self, a: List[int], b: List[int]) -> List[int]:
        return [(x + y) % self.q for x, y in zip(a, b)]

    def _poly_mul_mod_xn1_and_q(self, a: List[int], b: List[int]) -> List[int]:
        result = [0] * self.n
        for i in range(self.n):
            for j in range(self.n):
                idx = (i + j) % self.n
                sign = -1 if (i + j) >= self.n else 1
                result[idx] += sign * a[i] * b[j]
        return [x % self.q for x in result]

    def _transpose_matrix(self, matrix: List[List[List[int]]]) -> List[List[List[int]]]:
        return [list(row) for row in zip(*matrix)]

    def _matrix_vector_mul(self, matrix: List[List[List[int]]], vector: List[List[int]]) -> List[List[int]]:
        result = []
        for i in range(self.l):
            acc = [0] * self.n
            for j in range(self.l):
                product = self._poly_mul_mod_xn1_and_q(matrix[i][j], vector[j])
                acc = self._poly_add_mod_q(acc, product)
            result.append(acc)
        return result
    
    def _hash_h2(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha512(joined.encode()).hexdigest()

    def _xor_bytes(self, data: bytes, key_stream: bytes) -> bytes:
        return bytes(b ^ key_stream[i % len(key_stream)] for i, b in enumerate(data))
    
    def _encrypt_with_pk(self, plaintext: str, pk) -> str:
        key_stream = hashlib.sha256(str(pk).encode()).digest()
        cipher_bytes = self._xor_bytes(plaintext.encode(), key_stream)
        return base64.b64encode(cipher_bytes).decode()
    
    def _xor_text_with_hash(self, text: str, hash_hex: str) -> str:
        text_bytes = text.encode()
        key_bytes = bytes.fromhex(hash_hex)
        xored = bytes(
            text_bytes[i] ^ key_bytes[i % len(key_bytes)]
            for i in range(len(text_bytes))
        )
        return base64.b64encode(xored).decode()

    def _generate_temporary_identity(self) -> str:
        return f"TID_{secrets.token_hex(8)}"

    def _decrypt_with_sk(self, ciphertext: str) -> str:

        if self.pk is None:
            raise ValueError("Server public/private key material is not initialized.")

        key_stream = hashlib.sha256(str(self.pk).encode()).digest()
        cipher_bytes = base64.b64decode(ciphertext.encode())
        plain_bytes = self._xor_bytes(cipher_bytes, key_stream)
        return plain_bytes.decode()

    def _derive_common_session_key(self, plaintext: str) -> str:
        return self._hash_h1("SESSION_KEY", self.pk, plaintext)

    def _xor_hex_strings(self, hex1: str, hex2: str) -> str:
        x = int(hex1, 16) ^ int(hex2, 16)
        width = max(len(hex1), len(hex2))
        return f"{x:0{width}x}"

    def _random_mod_q(self) -> int:
        return random.randrange(self.q)

    def setup_phase(self) -> None:
        self.seedA = self._random_256_bit_seed()
        self.A = self._generate_matrix_from_seed(self.seedA)
        self.s = self._sample_vector()
        self.h = self._constant_h_vector()

        A_transpose = self._transpose_matrix(self.A)
        At_s = self._matrix_vector_mul(A_transpose, self.s)

        self.b = []
        for i in range(self.l):
            self.b.append(self._poly_add_mod_q(At_s[i], self.h[i]))

        self.pk = (self.seedA, self.b)
        self.z = self._random_256_bit_seed()
        self.pkh = self._hash_object(self.pk)
        self.sk = (self.z, self.pkh, self.pk, self.s)

        self.delta = {
            "Rq": self.Rq,
            "p": self.p,
            "q": self.q,
            "beta_chi_domain": f"R_{self.q}^({self.l}x1)"
        }

    def process_registration(self, registration_message: Dict[str, Any]) -> Dict[str, Any]:

        user_id = registration_message["IDi"]
        beta_i = registration_message["beta_i"]

        if self.rs is None:
            self.rs = self._random_mod_q()

        gamma_i = self._hash_h1(self.rs, user_id)
        lambda_i = self._xor_hex_strings(beta_i, gamma_i)

        self.user_db[user_id] = {
            "gamma_i": gamma_i,
            "lambda_i": lambda_i
        }

        return {
            "lambda_i": lambda_i,
            "pk": self.pk
        }

    def get_public_parameters(self) -> Dict[str, Any]:
        return self.delta

    def get_public_key(self):
        return self.pk


    def debug_print_login_step_3(self) -> None:
        print("\n=== Server Login Step 3 ===")
        print(f"IDi = {self.current_login_session.get('IDi')}")
        print(f"T1 = {self.current_login_session.get('T1')}")
        print(f"T2 = {self.current_login_session.get('T2')}")
        print(f"rt = {self.current_login_session.get('rt')}")
        print(f"gamma_i = {self.current_login_session.get('gamma_i')}")
        print(f"K = {self.current_login_session.get('K')}")
        print(f"v = {self.current_login_session.get('v')}")

    def process_login_step_3(self, login_message: Dict[str, Any]) -> Dict[str, Any]:
        """
        Login phase step 3:
        - decrypt ct using sk
        - check |T2 - T1| <= delta_t
        - check IDi and gamma_i
        - rebuild m' and ct' and verify ct == ct'
        - compute K
        - send v = H1(K || gamma_i || T1 || rt)
        """
        ct = login_message["ct"]

        plaintext = self._decrypt_with_sk(ct)
        message_obj = json.loads(plaintext)

        user_id = message_obj["IDi"]
        T1 = message_obj["T1"]
        rt = message_obj["rt"]
        T2 = int(time.time())

        if abs(T2 - T1) > self.delta_t:
            return {"status": "error", "reason": "timestamp_invalid"}

        if user_id not in self.user_db:
            return {"status": "error", "reason": "invalid_user"}

        gamma_i = self.user_db[user_id]["gamma_i"]

        rebuilt_plaintext = json.dumps(
            {
                "IDi": user_id,
                "T1": T1,
                "rt": rt,
            },
            sort_keys=True,
        )
        ct_prime = self._encrypt_with_pk(rebuilt_plaintext, self.pk)

        if ct != ct_prime:
            return {"status": "error", "reason": "ciphertext_mismatch"}

        K = self._derive_common_session_key(rebuilt_plaintext)
        v = self._hash_h1(K, gamma_i, T1, rt)

        self.current_login_session = {
            "IDi": user_id,
            "T1": T1,
            "T2": T2,
            "rt": rt,
            "gamma_i": gamma_i,
            "K": K,
            "ct": ct,
            "ct_prime": ct_prime,
            "v": v,
        }

        return {
            "status": "ok",
            "v": v,
            
        }
    
    def debug_print_access_control_step_1(self) -> None:
        print("\n=== Access Control Step 1 ===")
        print(f"IDi = {self.current_access_control.get('IDi')}")
        print(f"ID_it = {self.current_access_control.get('ID_it')}")
        print(f"T3 = {self.current_access_control.get('T3')}")
        print(f"K = {self.current_access_control.get('K')}")
        print(f"theta = {self.current_access_control.get('theta')}")
        print(f"R = {self.current_access_control.get('R')}")
        print(f"W = {self.current_access_control.get('W')}")
        print(f"device_message = {self.device_message}")
    
    def start_access_control_phase(self) -> Dict[str, Any]:

        if not self.current_login_session:
            raise ValueError("Login phase must complete before access control phase starts.")

        user_id = self.current_login_session["IDi"]
        K = self.current_login_session["K"]
        T3 = int(time.time())
        ID_it = self._generate_temporary_identity()

        theta = self._hash_h2(user_id, K)

        plain_R = json.dumps(
            {
                "IDi": user_id,
                "ID_it": ID_it,
                "T3": T3,
            },
            sort_keys=True,
        )
        R = self._xor_text_with_hash(plain_R, theta)
        W = self._hash_h1(user_id, ID_it, T3)

        self.current_access_control = {
            "IDi": user_id,
            "ID_it": ID_it,
            "T3": T3,
            "K": K,
            "theta": theta,
            "R_plain": plain_R,
            "R": R,
            "W": W,
        }

        self.device_message = {
            "ID_it": ID_it,
            "T3": T3,
            "K": K,
        }

        return {
            "user_message": {
                "R": R,
                "W": W,
            },
            "device_message": self.device_message,
        }