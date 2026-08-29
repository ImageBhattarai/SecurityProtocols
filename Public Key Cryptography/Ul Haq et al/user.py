# user.py

import hashlib
import secrets
from tinyec import ec
import secrets

class User:
    def __init__(self, IDUi: str, PWUi: str, public_params):
        self.IDUi = IDUi
        self.PWUi = PWUi

        self.curve = public_params["curve"]
        self.P = public_params["P"]
        self.q = public_params["q"]
        self.PubRC = public_params["PubRC"]

        self.a0 = None
        self.RPWUi = None
        self.PsiUi = None
        self.phiUi = None
        self.n1 = None
        self.n2 = None
        self.K = None
        self.Mij = None
        self.EKi = None
        self.sigmaUi = None
        self.EUi = None

    def _hash_to_int(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q

    def _point_to_str(self, point) -> str:
        return f"{point.x},{point.y}"
    
    def h3(self, point) -> bytes:
        return hashlib.sha256(self._point_to_str(point).encode()).digest()

    def _decode_point_and_int(self, data: bytes):
        x = int.from_bytes(data[:32], "big")
        y = int.from_bytes(data[32:64], "big")
        value = int.from_bytes(data[64:96], "big")

        point = ec.Point(self.curve, x, y)
        return point, value

    def _expand_bytes(self, data: bytes, target_len: int) -> bytes:
        return (data * ((target_len // len(data)) + 1))[:target_len]

    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def h0(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q
    
    def h2(self, point, value: int) -> int:
        return self._hash_to_int(self._point_to_str(point) + str(value))

    def h6(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()
    
    def h4(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()


    def h5(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()

    def create_registration_request(self):

        self.a0 = secrets.token_hex(16)
        self.RPWUi = self.h0(self.PWUi + self.a0)

        return {
            "IDUi": self.IDUi,
            "RPWUi": self.RPWUi,
        }
    
    def receive_registration_response(self, response):


        self.betaUi = response["betaUi"]
        self.AuthUi = response["AuthUi"]

        self.smart_card = {
            "betaUi": self.betaUi,
            "AuthUi": self.AuthUi,
            "a0": self.a0
        }

    def login(self, IDUi_input: str, PWUi_input: str) -> bool:

        RPWUi_prime = self.h0(PWUi_input + self.a0)

        betaUi = self.smart_card["betaUi"]
        AuthUi = self.smart_card["AuthUi"]

        mask = self._expand_bytes(
            self.h6(IDUi_input + str(RPWUi_prime)),
            len(betaUi)
        )

        plain = self._xor_bytes(betaUi, mask)

        PsiUi, phiUi = self._decode_point_and_int(plain)

        AuthUi_prime = self.h2(PsiUi, phiUi)

        if AuthUi_prime != AuthUi:
            return False

        self.PsiUi = PsiUi
        self.phiUi = phiUi
        return True
    
    def _encode_id_and_point(self, identity: str, point) -> bytes:
        id_bytes = identity.encode()
        id_len = len(id_bytes).to_bytes(2, "big")

        x_bytes = int(point.x).to_bytes(32, "big")
        y_bytes = int(point.y).to_bytes(32, "big")

        return id_len + id_bytes + x_bytes + y_bytes
    

    def create_mutual_auth_message(self, server_public_info: dict):

        if self.PsiUi is None or self.phiUi is None:
            raise ValueError("User must pass MV1 login before MV2")

        IDSj = server_public_info["IDSj"]
        PubSj = server_public_info["PubSj"]

        self.n1 = secrets.randbelow(self.q - 1) + 1
        self.n2 = secrets.randbelow(self.q - 1) + 1

        h0_IDSj = self.h0(IDSj)

        base_point = self.PubRC - (h0_IDSj * PubSj)

        self.K = self.n1 * base_point
        self.Mij = self.n1 * PubSj
        self.EKi = self.n2 * self.P

        self.sigmaUi = (self.phiUi + self.n2) % self.q

        plain = self._encode_id_and_point(self.IDUi, self.PsiUi)
        mask = self._expand_bytes(self.h3(self.K), len(plain))

        self.EUi = self._xor_bytes(plain, mask)

        return {
            "Mij": self.Mij,
            "EKi": self.EKi,
            "sigmaUi": self.sigmaUi,
            "EUi": self.EUi,
        }
    
    def process_server_response(self, response: dict, server_public_info: dict):

        EKj = response["EKj"]
        received_MAC = response["MAC"]
        IDSj = server_public_info["IDSj"]

        EKij = self.n2 * EKj

        SKij = self.h4(
            self.IDUi
            + IDSj
            + self._point_to_str(EKij)
            + self._point_to_str(self.K)
        )

        MAC_star = self.h5(
            self.IDUi
            + self._point_to_str(EKj)
            + self._point_to_str(self.K)
            + SKij.hex()
        )

        if MAC_star != received_MAC:
            raise ValueError("Server authentication failed")

        self.SKij = SKij
        return SKij