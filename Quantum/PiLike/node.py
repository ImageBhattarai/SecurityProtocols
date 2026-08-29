from typing import Dict, Any
import time
import random
from typing import List

class Node:
    def __init__(self, node_id: str):
        self.ID = node_id
        self.sk = None
        self.R = None
        self.public_params = None
        self.q = None
        self.n = None
        self.X = None

        self.x = None
        self.A = None
        self.delta = None
        self.T = None
        self.S = None
        self.k = None
        self.theta = None
        self.session_key = None
        self.peer_id = None
        self.peer_T = None

    def set_public_params(self, public_params: Dict[str, Any]) -> None:
        self.public_params = public_params
        self.q = public_params["q"]
        self.n = public_params["n"]
        self.X = public_params["X"]

    def _random_small_vector(self, length: int, alpha: int) -> List[int]:
        return [random.randint(-alpha, alpha) % self.q for _ in range(length)]

    def _row_vector_times_matrix_mod_q(self, row_vec: List[int], matrix: List[List[int]]) -> List[int]:
        n = len(row_vec)
        result = [0] * n
        for j in range(n):
            acc = 0
            for i in range(n):
                acc += row_vec[i] * matrix[i][j]
            result[j] = acc % self.q
        return result

    def _product_mod_q(self, vec: List[int]) -> int:
        acc = 1
        for x in vec:
            acc = (acc * x) % self.q
        return acc

    def _scalar_vector_mul_mod_q(self, scalar: int, vec: List[int]) -> List[int]:
        return [(scalar * x) % self.q for x in vec]

    def _vector_add_mod_q(self, a: List[int], b: List[int]) -> List[int]:
        return [(x + y) % self.q for x, y in zip(a, b)]
    
    def _transpose_matrix(self, matrix: List[List[int]]) -> List[List[int]]:
        return [list(row) for row in zip(*matrix)]

    def _matrix_add_mod_q(self, a: List[List[int]], b: List[List[int]]) -> List[List[int]]:
        return [[(x + y) % self.q for x, y in zip(row_a, row_b)] for row_a, row_b in zip(a, b)]

    def _vector_add_mod_q(self, a: List[int], b: List[int]) -> List[int]:
        return [(x + y) % self.q for x, y in zip(a, b)]
    
    def _dot_product_mod_q(self, a: List[int], b: List[int]) -> int:
        return sum(x * y for x, y in zip(a, b)) % self.q

    def request_private_key(self) -> Dict[str, Any]:
        """
        Step 1:
        Node requests PKG for its private key along with identity ID.
        """
        return {"ID": self.ID}

    def receive_private_key(self, response: Dict[str, Any]) -> Dict[str, Any]:
        """
        Step 2(c):
        Securely receive (sk_i, R_i) from PKG.
        """
        if response.get("status") != "ok":
            return {
                "status": "error",
                "reason": "private_key_extraction_failed"
            }

        self.sk = response["sk"]
        self.R = response["R"]
        self.k = response["k"]

        return {
            "status": "ok",
            "ID": self.ID,
            "sk": self.sk,
            "R": self.R,
            "k": self.k
        }

    def debug_print_private_key(self) -> None:
        print(f"=== Private Key for {self.ID} ===")
        print(f"sk = {self.sk}")
        print(f"R = {self.R}")
        print(f"k = {self.k}")

    def create_session_message_step_1_2(self, alpha: int = 2) -> Dict[str, Any]:

        if self.public_params is None:
            return {
                "status": "error",
                "reason": "missing_public_params"
            }

        if self.sk is None or self.R is None:
            return {
                "status": "error",
                "reason": "missing_private_key_material"
            }

        self.x = self._random_small_vector(self.n, alpha)
        self.A = self._row_vector_times_matrix_mod_q(self.x, self.X)

        self.T = int(time.time())
        h2_val = self.public_params["H2"](f"{self.ID}||{self.T}")
        self.delta = (h2_val + self._product_mod_q(self.A)) % self.q

        if self.k is None:
            return {
                "status": "error",
                "reason": "missing_k_value"
            }

        k_inv = pow(self.k, -1, self.q)
        scalar = (self.delta * k_inv) % self.q
        scaled_sk = self._scalar_vector_mul_mod_q(scalar, self.sk)
        self.S = self._vector_add_mod_q(self.x, scaled_sk)

        return {
            "status": "ok",
            "message": {
                "A1": self.A,
                "R1": self.R,
                "T1": self.T,
                "S1": self.S
            }
        }
    
    def process_session_message_step_3_4_5(self, incoming_message: Dict[str, Any], initiator_id: str, alpha: int = 2) -> Dict[str, Any]:

        msg = incoming_message["message"]
        A1 = msg["A1"]
        R1 = msg["R1"]
        T1 = msg["T1"]
        S1 = msg["S1"]

        delta1 = (self.public_params["H2"](f"{initiator_id}||{T1}") + self._product_mod_q(A1)) % self.q

        lhs = self._row_vector_times_matrix_mod_q(S1, self.X)

        P_plus_R1 = self._vector_add_mod_q(self.public_params["P"], R1)
        rhs = self._vector_add_mod_q(
            A1,
            self._scalar_vector_mul_mod_q(delta1, P_plus_R1)
        )

        if lhs != rhs:
            return {
                "status": "error",
                "reason": "verification_failed_step_3"
            }

        self.x = self._random_small_vector(self.n, alpha)
        X_t = self._transpose_matrix(self.X)

        A2_prime = self._row_vector_times_matrix_mod_q(self.x, X_t)
        A2 = self._row_vector_times_matrix_mod_q(self.x, self.X)

        self.T = int(time.time())
        self.delta = (self.public_params["H2"](f"{self.ID}||{self.T}") + self._product_mod_q(A2)) % self.q

        k_inv = pow(self.k, -1, self.q)
        scalar = (self.delta * k_inv) % self.q
        scaled_sk = self._scalar_vector_mul_mod_q(scalar, self.sk)
        self.S = self._vector_add_mod_q(self.x, scaled_sk)
        self.A = A2

        self.peer_id = initiator_id
        self.peer_T = T1

        return {
            "status": "ok",
            "message": {
                "A2": A2,
                "A2_prime": A2_prime,
                "R2": self.R,
                "T2": self.T,
                "S2": self.S
            }
        }
    
    def compute_session_key_step_6(self, incoming_message: Dict[str, Any], initiator_id: str) -> Dict[str, Any]:

        msg = incoming_message["message"]
        A1 = msg["A1"]
        T1 = msg["T1"]

        self.theta = self._dot_product_mod_q(self.x, A1)
        self.session_key = self.public_params["H3"](f"{self.theta}||{initiator_id}||{self.ID}||{T1}||{self.T}")

        return {
            "status": "ok",
            "theta2": self.theta,
            "K2": self.session_key
        }
    
    def debug_print_session_key(self) -> None:
        print(f"=== Session Key for {self.ID} ===")
        print(f"peer_id = {self.peer_id}")
        print(f"theta = {self.theta}")
        print(f"session_key = {self.session_key}")
    
    def process_session_message_step_7_8(self, incoming_message: Dict[str, Any], responder_id: str) -> Dict[str, Any]:

        msg = incoming_message["message"]
        A2 = msg["A2"]
        A2_prime = msg["A2_prime"]
        R2 = msg["R2"]
        T2 = msg["T2"]
        S2 = msg["S2"]

        delta2 = (self.public_params["H2"](f"{responder_id}||{T2}") + self._product_mod_q(A2)) % self.q

        lhs = self._row_vector_times_matrix_mod_q(S2, self.X)
        P_plus_R2 = self._vector_add_mod_q(self.public_params["P"], R2)
        rhs = self._vector_add_mod_q(
            A2,
            self._scalar_vector_mul_mod_q(delta2, P_plus_R2)
        )

        if lhs != rhs:
            return {
                "status": "error",
                "reason": "verification_failed_step_7"
            }

        self.theta = self._dot_product_mod_q(A2_prime, self.x)
        self.session_key = self.public_params["H3"](f"{self.theta}||{self.ID}||{responder_id}||{self.T}||{T2}")
        self.peer_id = responder_id
        self.peer_T = T2

        return {
            "status": "ok",
            "theta1": self.theta,
            "K1": self.session_key
        }