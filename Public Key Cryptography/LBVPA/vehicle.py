# vehicle.py
import hashlib
from tinyec import ec
import secrets
from datetime import datetime, timezone, timedelta


class Vehicle:
    def __init__(self, IDi: str, UIDi: str, PWi: str, public_params):
        self.IDi = IDi
        self.UIDi = UIDi
        self.PWi = PWi
        self.Ai = None
        self.xi = None
        self.last_PIDi = None

        self.curve = public_params["curve"]
        self.P = public_params["P"]
        self.q = public_params["q"]
        self.Ppub = public_params["Ppub"]

        # values received later from TA
        self.Bi = None
        self.Ci = None
        self.ski = None

    def h0(self, data: str) -> int:
        import hashlib
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q

    def h1(self, data: str) -> bytes:
        return hashlib.sha256(data.encode()).digest()

    def h2(self, data: str, point) -> int:
        return self._hash_to_int(data + self._point_to_str(point))
    
    def h4(self, point1, point2, data: str) -> bytes:
        return hashlib.sha256(
            (self._point_to_str(point1) + self._point_to_str(point2) + data).encode()
        ).digest()

    def h5(self, data1: str, data2: str, point) -> int:
        return self._hash_to_int(data1 + data2 + self._point_to_str(point))

    def _xor_string_with_bytes(self, text: str, hash_bytes: bytes) -> bytes:
        text_bytes = text.encode()
        repeated_hash = self._repeat_bytes(hash_bytes, len(text_bytes))
        return bytes(a ^ b for a, b in zip(text_bytes, repeated_hash))
    
    def _hash_to_int(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q

    def _point_to_str(self, point) -> str:
        return f"{point.x},{point.y}"

    def _point_from_bytes(self, data: bytes):
        x = int.from_bytes(data[:32], "big")
        y = int.from_bytes(data[32:], "big")
        return ec.Point(self.curve, x, y)

    def _xor_hash_with_point_bytes(self, encrypted_point: bytes, hash_bytes: bytes):
        repeated_hash = self._repeat_bytes(hash_bytes, len(encrypted_point))
        point_bytes = bytes(a ^ b for a, b in zip(encrypted_point, repeated_hash))
        return self._point_from_bytes(point_bytes)

    def _repeat_bytes(self, data: bytes, target_len: int) -> bytes:
        return (data * ((target_len // len(data)) + 1))[:target_len]
    
    def h6(self, point, data1: str, data2: str) -> bytes:
        return hashlib.sha256(
            (self._point_to_str(point) + data1 + data2).encode()
        ).digest()
    
    def _is_timestamp_valid(self, timestamp: str) -> bool:
        message_time = datetime.fromisoformat(timestamp)
        now = datetime.now(timezone.utc)
        return now - message_time <= timedelta(seconds=300)

    def create_registration_request(self):
        """
        EPWi = h0(UIDi || PWi)
        Send {IDi, EPWi} to TA
        """
        EPWi = self.h0(self.UIDi + self.PWi)

        return {
            "IDi": self.IDi,
            "EPWi": EPWi,
        }
    
    def receive_registration_response(self, response: dict):

        self.Bi = response["Bi"]
        self.Ci = response["Ci"]
        self.ski = response["ski"]

    def login(self, IDi: str, PWi: str, UIDi: str) -> bool:
        EPWi_prime = self.h0(UIDi + PWi)

        Ai_prime = self._xor_hash_with_point_bytes(self.Bi, self.h1(IDi))

        expected_Ci = self.h2(str(EPWi_prime), Ai_prime)

        if self.Ci == expected_Ci:
            self.Ai = Ai_prime
            return True

        return False
    
    def create_authentication_message(self):

        if self.Ai is None:
            raise ValueError("Vehicle must login before authentication")

        self.xi = secrets.randbelow(self.q - 1) + 1

        Xi = self.xi * self.P
        xiPpub = self.xi * self.Ppub

        Ti1 = datetime.now(timezone.utc).isoformat()

        h4_value = self.h4(xiPpub, self.Ai, Ti1)
        PIDi = self._xor_string_with_bytes(self.IDi, h4_value)
        self.last_PIDi = PIDi

        alpha_i = self.h5(PIDi.hex(), Ti1, Xi)

        sigma_i1 = (self.ski + alpha_i * self.xi) % self.q

        return {
            "Xi": Xi,
            "PIDi": PIDi,
            "Ai": self.Ai,
            "Ti1": Ti1,
            "sigma_i1": sigma_i1,
        }
    
    def process_fog_response(self, message: dict):

        YFj = message["YFj"]
        IDFj = message["IDFj"]
        DFj = message["DFj"]
        Tj1 = message["Tj1"]
        sigma_Fj2 = message["sigma_Fj2"]

        if not self._is_timestamp_valid(Tj1):
            raise ValueError("Fog response expired")

        sekij = self.h6(self.xi * YFj, self.last_PIDi.hex(), IDFj)

        beta_Fj = self.h5(sekij.hex(), Tj1, YFj)

        left_side = sigma_Fj2 * self.P
        right_side = DFj + (self.h2(IDFj, DFj) * self.Ppub) + (beta_Fj * YFj)

        if left_side != right_side:
            raise ValueError("Fog authentication failed")

        self.sekij = sekij
        return sekij