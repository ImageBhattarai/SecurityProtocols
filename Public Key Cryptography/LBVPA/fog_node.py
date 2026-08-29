# fog_node.py
import hashlib
import secrets
from datetime import datetime, timezone, timedelta


class FogNode:
    def __init__(self, IDFj: str, public_params):
        self.IDFj = IDFj

        self.curve = public_params["curve"]
        self.P = public_params["P"]
        self.q = public_params["q"]
        self.Ppub = public_params["Ppub"]

        self.DFj = None
        self.skFj = None
        self.timestamp_window_seconds = 300
        self.sekij = None
        self.yFj = None
    
    def h3(self, point) -> int:
        return self._hash_to_int(self._point_to_str(point))

    def h5(self, data1: str, data2: str, point) -> int:
        return self._hash_to_int(data1 + data2 + self._point_to_str(point))

    def h6(self, point, data1: str, data2: str) -> bytes:
        return hashlib.sha256(
            (self._point_to_str(point) + data1 + data2).encode()
        ).digest()

    def _hash_to_int(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q

    def _point_to_str(self, point) -> str:
        return f"{point.x},{point.y}"

    def _is_timestamp_valid(self, timestamp: str) -> bool:
        message_time = datetime.fromisoformat(timestamp)
        now = datetime.now(timezone.utc)

        return now - message_time <= timedelta(seconds=self.timestamp_window_seconds)

    def create_registration_request(self):
        return self.IDFj

    def receive_registration_response(self, response: dict):
        """
        Fog node stores {skFj, P} secretly.
        """
        self.DFj = response["DFj"]
        self.skFj = response["skFj"]

    def process_vehicle_authentication_message(self, message: dict):
        Xi = message["Xi"]
        PIDi = message["PIDi"]
        Ai = message["Ai"]
        Ti1 = message["Ti1"]
        sigma_i1 = message["sigma_i1"]

        if not self._is_timestamp_valid(Ti1):
            raise ValueError("Vehicle authentication message expired")

        alpha_i = self.h5(PIDi.hex(), Ti1, Xi)

        left_side = sigma_i1 * self.P
        right_side = Ai + (self.h3(Ai) * self.Ppub) + (alpha_i * Xi)

        if left_side != right_side:
            raise ValueError("Vehicle signature verification failed")

        self.yFj = secrets.randbelow(self.q - 1) + 1

        YFj = self.yFj * self.P
        shared_point = self.yFj * Xi

        self.sekij = self.h6(shared_point, PIDi.hex(), self.IDFj)

        Tj1 = datetime.now(timezone.utc).isoformat()

        beta_Fj = self.h5(self.sekij.hex(), Tj1, YFj)

        sigma_Fj2 = (self.skFj + beta_Fj * self.yFj) % self.q

        return {
            "YFj": YFj,
            "IDFj": self.IDFj,
            "DFj": self.DFj,
            "Tj1": Tj1,
            "sigma_Fj2": sigma_Fj2,
        }