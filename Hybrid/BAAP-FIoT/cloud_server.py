# cloud_server.py

import hashlib
import secrets


class CloudServer:
    def __init__(self, IDcs, public_params):
        self.IDcs = IDcs
        self.public_params = public_params

        self.curve = public_params["curve"]
        self.P = public_params["P"]
        self.n = public_params["n"]

        self.kcs = secrets.randbelow(self.n - 1) + 1
        self.Qcs = self.kcs * self.P

        self.PIDcs = None
        self.TIDcs = None

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()

    def create_registration_request(self):
        return {
            "IDcs": self.IDcs,
            "Qcs": self.Qcs
        }

    def receive_registration_response(self, response):
        self.PIDcs = response["PIDcs"]
        self.TIDcs = response["TIDcs"]