# system_admin.py

import hashlib
import secrets
import math


class SystemAdmin:
    def __init__(self):
        self.x = 5
        self.modulus = 1000000007
        self.hash_name = "SHA-256"
        self.ground_station_public_keys = {}

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()

    def chebyshev(self, degree, x_value=None):
        if x_value is None:
            x_value = self.x

        degree = int(degree)
        x_value = int(float(x_value))

        return pow(x_value, degree, self.modulus)

    def generate_ground_station_keys(self, ground_station):
        private_key = secrets.randbelow(10**6) + 1
        public_key = self.chebyshev(private_key)

        ground_station.receive_private_key(private_key)

        self.ground_station_public_keys[
            ground_station.station_id
        ] = public_key

        return public_key

    def ckeygen(self, secret):
        trapdoor_key = self.hash_data(f"TRK_{secret}")
        public_key = self.hash_data(f"PUK_{secret}")
        return trapdoor_key, public_key

    def chash(self, public_key, message, random_value):
        return self.hash_data(
            f"{public_key}{message}{random_value}"
        )

    def chashver(self, public_key, message, random_value, hash_value):
        return (
            self.chash(public_key, message, random_value)
            == hash_value
        )

    def chashcol(self, trapdoor_key, old_message, old_random, hash_value, new_message):
        return self.hash_data(
            f"{trapdoor_key}{old_message}{old_random}{hash_value}{new_message}"
        )

    def initialize_system(self, blockchain):
        genesis_data = {
            "T(n)(x)": "Chebyshev polynomial",
            "x": self.x,
            "H": self.hash_name,
            "CH": "Chameleon hash",
            "ground_station_public_keys": self.ground_station_public_keys
        }

        blockchain.create_genesis_block(genesis_data)

        return genesis_data