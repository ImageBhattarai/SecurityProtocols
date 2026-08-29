# gss.py

import hashlib
import secrets
from tinyec import registry
import time


class GSS:
    def __init__(self):
        # ECC setup
        self.curve = registry.get_curve("secp256r1")
        self.P = self.curve.g
        self.q = self.curve.field.n
        self.drone_database = {}
        self.user_database = {}

        # secret master key k
        self.k = secrets.randbelow(self.q - 1) + 1

        # public key Ppub = k.P
        self.Ppub = self.k * self.P

        # tolerated biometric error threshold
        self.t = 5

        self.public_params = {
            "curve": self.curve,
            "P": self.P,
            "q": self.q,
            "Ppub": self.Ppub,
            "h": self.h,
            "Gen": self.Gen,
            "Rep": self.Rep,
            "t": self.t,
        }

    def _int_to_string(self, value: int) -> str:
        length = (value.bit_length() + 7) // 8
        return value.to_bytes(length, "big").decode()

    def h(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q

    def Gen(self, BIOi: str):

        tau_i = secrets.token_hex(16)
        sigma_i = self.h(BIOi + tau_i)

        return sigma_i, tau_i

    def Rep(self, BIOi_prime: str, tau_i: str):

        return self.h(BIOi_prime + tau_i)

    def get_public_params(self):
        return self.public_params
    
    def predeploy_drone(self, drone, drone_index):


        IDDRj = f"DRONE_{drone_index:03}"

        RIDDRj = self.h(IDDRj + str(self.k))

        drone.store_predeployment_data(IDDRj, RIDDRj)

        self.drone_database[IDDRj] = {
            "RIDDRj": RIDDRj
        }

        return {
            "IDDRj": IDDRj,
            "RIDDRj": RIDDRj
        }
    
    def register_user(self, RIDi):
        """
        GSS computes:
        Ri = h(RIDi || k)
        """

        Ri = self.h(str(RIDi) + str(self.k))

        self.user_database[RIDi] = {
            "Ri": Ri
        }

        return Ri
    

    def process_login_request(self, msg1):


        current_time = int(time.time())

        Tu = msg1["Tu"]

        # freshness check
        if abs(current_time - Tu) > 60:
            raise ValueError("Timestamp expired")

        Ei = msg1["Ei"]
        RIDi_prime = msg1["RIDi_prime"]
        IDDRj_prime = msg1["IDDRj_prime"]
        r2_prime = msg1["r2_prime"]
        Mi = msg1["Mi"]

        # Ns = Mi.k
        Ns = self.k * Mi

        Nx_s = int(Ns.x)
        Ny_s = int(Ns.y)

        # recover values
        G = Ei ^ Nx_s

        r2 = r2_prime ^ Nx_s

        RIDi = RIDi_prime ^ Nx_s

        IDDRj_int = IDDRj_prime ^ Nx_s

        IDDRj = self._int_to_string(IDDRj_int)

        # verify user
        Ri = self.h(str(RIDi) + str(self.k))

        G_check = self.h(str(Ri) + str(Tu))

        if G != G_check:
            raise ValueError("User authentication failed")

        # verify drone exists
        if IDDRj not in self.drone_database:
            raise ValueError("Drone does not exist")

        Ts = int(time.time())

        RIDDRj = self.h(IDDRj + str(self.k))

        V = self.h(
            str(RIDi)
            + str(r2)
            + IDDRj
            + str(Tu)
        )

        V_prime = RIDDRj ^ V

        W = self.h(
            str(RIDDRj)
            + str(V)
            + str(Ts)
        )

        W_prime = RIDDRj ^ W

        PIDi = self.h(
            str(Ns)
            + str(RIDi)
        )

        PIDDRj = self.h(
            str(RIDDRj)
            + str(Ts)
            + IDDRj
        )

        return {
            "PIDi": PIDi,
            "PIDDRj": PIDDRj,
            "W_prime": W_prime,
            "V_prime": V_prime,
            "Ts": Ts,
        }