
import hashlib
import secrets
from tinyec import registry
import secrets


class TrustedAuthority:
    def __init__(self):
        self.curve = registry.get_curve("secp256r1")

        # Generator point P and group order q
        self.P = self.curve.g
        self.q = self.curve.field.n

        # TA private key s ∈ Z*q
        self.s = secrets.randbelow(self.q - 1) + 1

        # TA public key Ppub = sP
        self.Ppub = self.s * self.P
        self.registered_vehicles = {}
        self.vehicle_blacklist = set()
        self.registered_fog_nodes = {}

        self.public_params = {
            "curve": self.curve,
            "P": self.P,
            "q": self.q,
            "Ppub": self.Ppub,
        }

    # h0 : {0,1}* -> Z*q
    def h0(self, data: str) -> int:
        return self._hash_to_int(data)

    # h1 : {0,1}* -> {0,1}^l
    def h1(self, data: str) -> bytes:
        return self._hash_to_bytes(data)

    # h2 : {0,1}* × G -> Z*q
    def h2(self, data: str, point) -> int:
        return self._hash_to_int(data + self._point_to_str(point))

    # h3 : G -> Z*q
    def h3(self, point) -> int:
        return self._hash_to_int(self._point_to_str(point))

    # h4 : G × G × {0,1}* -> {0,1}^l
    def h4(self, point1, point2, data: str) -> bytes:
        return self._hash_to_bytes(
            self._point_to_str(point1) + self._point_to_str(point2) + data
        )

    # h5 : {0,1}* × {0,1}* × G -> Z*q
    def h5(self, data1: str, data2: str, point) -> int:
        return self._hash_to_int(data1 + data2 + self._point_to_str(point))

    # h6 : G × {0,1}* × {0,1}* -> {0,1}^l
    def h6(self, point, data1: str, data2: str) -> bytes:
        return self._hash_to_bytes(self._point_to_str(point) + data1 + data2)

    def _hash_to_int(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q

    def _hash_to_bytes(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()

    def _point_to_str(self, point) -> str:
        return f"{point.x},{point.y}"


    def _xor_point_with_hash(self, point, hash_bytes: bytes) -> bytes:
        point_bytes = self._point_to_bytes(point)
        repeated_hash = self._repeat_bytes(hash_bytes, len(point_bytes))
        return bytes(a ^ b for a, b in zip(point_bytes, repeated_hash))

    def _point_to_bytes(self, point) -> bytes:
        x_bytes = int(point.x).to_bytes(32, "big")
        y_bytes = int(point.y).to_bytes(32, "big")
        return x_bytes + y_bytes

    def _repeat_bytes(self, data: bytes, target_len: int) -> bytes:
        return (data * ((target_len // len(data)) + 1))[:target_len]

    def get_public_params(self):
        return self.public_params
    
    def register_vehicle(self, registration_request: dict):
        IDi = registration_request["IDi"]
        EPWi = registration_request["EPWi"]

        if IDi in self.registered_vehicles:
            raise ValueError(f"Vehicle {IDi} is already registered")

        if IDi in self.vehicle_blacklist:
            raise ValueError(f"Vehicle {IDi} is blacklisted")

        ri = secrets.randbelow(self.q - 1) + 1

        Ai = ri * self.P
        Bi = self._xor_point_with_hash(Ai, self.h1(IDi))
        Ci = self.h2(str(EPWi), Ai)

        ski = (ri + self.h3(Ai) * self.s) % self.q

        self.registered_vehicles[IDi] = {
            "Ai": Ai,
            "Bi": Bi,
            "Ci": Ci,
            "ski": ski,
        }

        return {
            "Bi": Bi,
            "Ci": Ci,
            "ski": ski,
        }

    def register_fog_node(self, IDFj: str):
        if not IDFj:
            raise ValueError("Fog node identity is invalid")

        if IDFj in self.registered_fog_nodes:
            raise ValueError(f"Fog node {IDFj} is already registered")

        dj = secrets.randbelow(self.q - 1) + 1

        DFj = dj * self.P
        skFj = (dj + self.h2(IDFj, DFj) * self.s) % self.q

        self.registered_fog_nodes[IDFj] = {
            "DFj": DFj,
            "skFj": skFj,
        }

        return {
            "DFj": DFj,
            "skFj": skFj,
        }