# registration_center.py

import hashlib
import secrets
from tinyec import registry


class RegistrationCenter:
    def __init__(self):
        self.curve = registry.get_curve("secp256r1")

        self.P = self.curve.g
        self.q = self.curve.field.n

        # RC private key: sRC ∈ Z*q
        self.sRC = secrets.randbelow(self.q - 1) + 1

        # RC public key: PubRC = sRC · P
        self.PubRC = self.sRC * self.P

        self.public_params = {
            "curve": self.curve,
            "P": self.P,
            "q": self.q,
            "PubRC": self.PubRC,
        }

    # h0 : {0,1}* -> Z*q
    def h0(self, data: str) -> int:
        return self._hash_to_int(data)

    # h1 : {0,1}* × G -> Z*q
    def h1(self, data: str, point) -> int:
        return self._hash_to_int(data + self._point_to_str(point))

    # h2 : G × Z*q -> Z*q
    def h2(self, point, value: int) -> int:
        return self._hash_to_int(self._point_to_str(point) + str(value))

    # h3 : G -> {0,1}*
    def h3(self, point) -> bytes:
        return self._hash_to_bytes(self._point_to_str(point))

    # h4 : {0,1}* × G × G -> {0,1}*
    def h4(self, data: str, point1, point2) -> bytes:
        return self._hash_to_bytes(
            data + self._point_to_str(point1) + self._point_to_str(point2)
        )

    # h5 : {0,1}* × G × G × {0,1}* -> Z*q
    def h5(self, data1: str, point1, point2, data2: str) -> int:
        return self._hash_to_int(
            data1 + self._point_to_str(point1) + self._point_to_str(point2) + data2
        )

    # h6 : {0,1}* -> {0,1}*
    def h6(self, data: str) -> bytes:
        return self._hash_to_bytes(data)

    def _hash_to_int(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q

    def _hash_to_bytes(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()

    def _point_to_str(self, point) -> str:
        return f"{point.x},{point.y}"

    def get_public_params(self):
        return self.public_params
    
    def _xor_bytes(self, a, b):
        return bytes(x ^ y for x, y in zip(a, b))
    
    def _encode_point_and_int(self, point, value: int) -> bytes:
        x_bytes = int(point.x).to_bytes(32, "big")
        y_bytes = int(point.y).to_bytes(32, "big")
        value_bytes = int(value).to_bytes(32, "big")
        return x_bytes + y_bytes + value_bytes

    def _expand_bytes(self, data: bytes, target_len: int) -> bytes:
        return (data * ((target_len // len(data)) + 1))[:target_len]

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))
    
    def register_user(self, request):
        IDUi = request["IDUi"]
        RPWUi = request["RPWUi"]

        bi = secrets.randbelow(self.q - 1) + 1

        PsiUi = bi * self.P
        phiUi = (self.h1(IDUi, PsiUi) * self.sRC + bi) % self.q

        plain = self._encode_point_and_int(PsiUi, phiUi)
        mask = self._expand_bytes(self.h6(IDUi + str(RPWUi)), len(plain))

        betaUi = self._xor_bytes(plain, mask)

        AuthUi = self.h2(PsiUi, phiUi)

        return {
            "betaUi": betaUi,
            "AuthUi": AuthUi
        }
        
    def register_server(self, request):
        """
        SR2 and SR3
        """
        IDSj = request["IDSj"]

        aj = secrets.randbelow(self.q - 1) + 1
        aj_inverse = pow(aj, -1, self.q)

        PubSj = aj * self.P

        sigmaSj = ((self.sRC * aj_inverse) - self.h0(IDSj)) % self.q

        return {
            "PubSj": PubSj,
            "sigmaSj": sigmaSj
        }