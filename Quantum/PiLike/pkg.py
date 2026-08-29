import hashlib
import math
import random
from typing import Any, Dict, List


class PKG:
    def __init__(self):
        self.m = None
        self.alpha = None
        self.q = None
        self.n = None
        self.X = None
        self.d = None
        self.P = None
        self.public_params = None

    # ---------------------------
    # Helper functions
    # ---------------------------

    def _next_prime(self, x: int) -> int:
        def is_prime(num: int) -> bool:
            if num < 2:
                return False
            if num == 2:
                return True
            if num % 2 == 0:
                return False
            limit = int(num ** 0.5) + 1
            for i in range(3, limit, 2):
                if num % i == 0:
                    return False
            return True

        candidate = max(2, x)
        while not is_prime(candidate):
            candidate += 1
        return candidate

    def _random_vector_mod_q(self, length: int) -> List[int]:
        return [random.randrange(self.q) for _ in range(length)]

    def _random_matrix_mod_q(self, rows: int, cols: int) -> List[List[int]]:
        return [[random.randrange(self.q) for _ in range(cols)] for _ in range(rows)]

    def _row_vector_times_matrix_mod_q(self, row_vec: List[int], matrix: List[List[int]]) -> List[int]:
        """
        row_vec: 1 x n
        matrix: n x n
        returns: 1 x n
        """
        n = len(row_vec)
        result = [0] * n
        for j in range(n):
            acc = 0
            for i in range(n):
                acc += row_vec[i] * matrix[i][j]
            result[j] = acc % self.q
        return result

    def _hash_to_zq(self, label: str, value: str) -> int:
        digest = hashlib.sha256(f"{label}||{value}".encode()).hexdigest()
        return int(digest, 16) % self.q
    
    def _vector_add_mod_q(self, a: List[int], b: List[int]) -> List[int]:
        return [(x + y) % self.q for x, y in zip(a, b)]

    def _scalar_vector_mul_mod_q(self, scalar: int, vec: List[int]) -> List[int]:
        return [(scalar * x) % self.q for x in vec]

    def _product_mod_q(self, vec: List[int]) -> int:
        acc = 1
        for x in vec:
            acc = (acc * x) % self.q
        return acc

    def H1(self, value: str) -> int:
        return self._hash_to_zq("H1", value)

    def H2(self, value: str) -> int:
        return self._hash_to_zq("H2", value)

    def H3(self, value: str) -> int:
        return self._hash_to_zq("H3", value)

    # ---------------------------
    # Setup phase
    # ---------------------------

    def setup(self, m: int, alpha: int = 2) -> Dict[str, Any]:
        """
        Implements PiLike Setup phase.

        1) selects q as a prime modulus and n >= 2m log q, along with X in Z_q^(n x n)
        2) selects d in Z_q^n randomly and calculates P = d^T * X
        3) selects three hash functions H1, H2, H3
        4) stores master secret key d and outputs public parameters
        """
        self.m = m
        self.alpha = alpha

        # Practical simulation choice for q
        base_q = max(3, alpha * m * m)
        self.q = self._next_prime(base_q)

        # Practical simulation choice for n using the paper form n >= 2m log q
        self.n = max(2, math.ceil(2 * m * math.log2(self.q)))

        self.X = self._random_matrix_mod_q(self.n, self.n)
        self.d = self._random_vector_mod_q(self.n)
        self.P = self._row_vector_times_matrix_mod_q(self.d, self.X)

        self.public_params = {
            "n": self.n,
            "q": self.q,
            "X": self.X,
            "P": self.P,
            "H1": self.H1,
            "H2": self.H2,
            "H3": self.H3,
        }

        return self.public_params

    def debug_print_setup(self) -> None:
        print("=== PKG Setup ===")
        print(f"m = {self.m}")
        print(f"alpha = {self.alpha}")
        print(f"q = {self.q}")
        print(f"n = {self.n}")
        print(f"d = {self.d}")
        print(f"P = {self.P}")


    def extract_private_key(self, request: Dict[str, Any]) -> Dict[str, Any]:

        node_id = request["ID"]

        if not node_id:
            return {
                "status": "error",
                "reason": "invalid_identity"
            }

        while True:
            r_i = self._random_vector_mod_q(self.n)
            R_i = self._row_vector_times_matrix_mod_q(r_i, self.X)

            k_i = (self.H1(node_id) + self._product_mod_q(R_i)) % self.q

            if k_i != 0:
                break

        r_plus_d = self._vector_add_mod_q(r_i, self.d)
        sk_i = self._scalar_vector_mul_mod_q(k_i, r_plus_d)

        return {
            "status": "ok",
            "sk": sk_i,
            "R": R_i,
            "k": k_i
        }