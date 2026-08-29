import hashlib
import secrets
from tinyec import ec


class Server:
    def __init__(self, IDSj: str, public_params):
        self.IDSj = IDSj

        self.curve = public_params["curve"]
        self.P = public_params["P"]
        self.q = public_params["q"]
        self.PubRC = public_params["PubRC"]

        self.PubSj = None
        self.sigmaSj = None

        self.n3 = None
        self.K = None
        self.EKj = None
        self.EKij = None
        self.SKij = None
        self.MAC = None

    def h1(self, data: str, point) -> int:
        return self._hash_to_int(data + self._point_to_str(point))


    def h3(self, point) -> bytes:
        return hashlib.sha256(self._point_to_str(point).encode()).digest()


    def h4(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()


    def h5(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()
    
    def _hash_to_int(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q


    def _point_to_str(self, point):
        return f"{point.x},{point.y}"


    def _expand_bytes(self, data: bytes, target_len: int):
        return (data * ((target_len // len(data)) + 1))[:target_len]


    def _xor_bytes(self, a: bytes, b: bytes):
        return bytes(x ^ y for x, y in zip(a, b))


    def _decode_id_and_point(self, data: bytes):
        id_len = int.from_bytes(data[:2], "big")
        IDUi = data[2:2 + id_len].decode()

        start = 2 + id_len
        x = int.from_bytes(data[start:start + 32], "big")
        y = int.from_bytes(data[start + 32:start + 64], "big")

        point = ec.Point(self.curve, x, y)

        return IDUi, point

    def create_registration_request(self):
        return {
            "IDSj": self.IDSj
        }
    
    def receive_registration_response(self, response):

        self.PubSj = response["PubSj"]
        self.sigmaSj = response["sigmaSj"]

        self.public_info = {
            "IDSj": self.IDSj,
            "PubSj": self.PubSj
        }

    def process_user_auth_message(self, message, public_params):

        Mij = message["Mij"]
        EKi = message["EKi"]
        sigmaUi = message["sigmaUi"]
        EUi = message["EUi"]

        P = public_params["P"]
        PubRC = public_params["PubRC"]

        # K* = σSj · Mij
        K_star = self.sigmaSj * Mij

        # Recover (IDUi || PsiUi)
        mask = self._expand_bytes(self.h3(K_star), len(EUi))
        plain = self._xor_bytes(EUi, mask)

        IDUi, PsiUi = self._decode_id_and_point(plain)

        # Verify equation
        left = sigmaUi * P

        right = (
            self.h1(IDUi, PsiUi) * PubRC
            + EKi
            + PsiUi
        )

        if left != right:
            raise ValueError("User authentication failed")

        # MV5
        self.n3 = secrets.randbelow(self.q - 1) + 1

        self.EKj = self.n3 * P
        self.EKij = self.n3 * EKi

        self.SKij = self.h4(
            IDUi
            + self.IDSj
            + self._point_to_str(self.EKij)
            + self._point_to_str(K_star)
        )

        self.MAC = self.h5(
            IDUi
            + self._point_to_str(self.EKj)
            + self._point_to_str(K_star)
            + self.SKij.hex()
        )

        return {
            "EKj": self.EKj,
            "MAC": self.MAC
        }