# user.py

import secrets
import time


class User:
    def __init__(self, public_params):
        self.public_params = public_params

        self.h = public_params["h"]
        self.Gen = public_params["Gen"]
        self.Rep = public_params["Rep"]

    def _string_to_int(self, value: str) -> int:
        return int.from_bytes(value.encode(), "big")

    def start_registration(self, IDi):


        self.IDi = IDi

        self.r0 = secrets.token_hex(16)

        self.RIDi = self.h(IDi + self.r0)

        return {
            "RIDi": self.RIDi
        }

    def complete_registration(self, Ri, PWDi, BIOi):
        """
        User completes registration
        """

        self.PWDi = PWDi
        self.BIOi = BIOi

        self.sigma_i, self.tau_i = self.Gen(BIOi)

        self.Ai = self.h(
            self.IDi + PWDi + str(self.sigma_i)
        )

        self.Ri_prime = Ri ^ self.h(
            PWDi + str(self.sigma_i)
        )

        self.RIDi_prime = self.RIDi ^ self.h(
            self.IDi + str(self.sigma_i)
        )

        self.mobile_device_memory = {
            "Ai": self.Ai,
            "Ri_prime": self.Ri_prime,
            "RIDi_prime": self.RIDi_prime,
            "tau_i": self.tau_i,
            "Gen": self.Gen,
            "Rep": self.Rep,
            "h": self.h,
        }

        return self.mobile_device_memory
    
    def create_login_request(self, IDi_input, PWDi_input, BIOi_input, IDDRj):

        sigma_i_prime = self.Rep(BIOi_input, self.tau_i)

        Ai_prime = self.h(
            IDi_input + PWDi_input + str(sigma_i_prime)
        )

        if Ai_prime != self.Ai:
            raise ValueError("User local login failed")

        self.r1 = secrets.randbelow(self.public_params["q"] - 1) + 1
        self.r2 = secrets.randbelow(self.public_params["q"] - 1) + 1

        P = self.public_params["P"]
        Ppub = self.public_params["Ppub"]

        self.Mi = self.r1 * P
        self.Ni = self.r1 * Ppub

        Nx_i = int(self.Ni.x)

        self.Ri = self.Ri_prime ^ self.h(
            PWDi_input + str(sigma_i_prime)
        )

        self.RIDi = self.RIDi_prime ^ self.h(
            IDi_input + str(sigma_i_prime)
        )

        self.Tu = int(time.time())

        self.G = self.h(str(self.Ri) + str(self.Tu))

        Ei = self.G ^ Nx_i
        r2_prime = self.r2 ^ Nx_i
        RIDi_prime_msg = self.RIDi ^ Nx_i
        IDDRj_prime = self._string_to_int(IDDRj) ^ Nx_i

        return {
            "Ei": Ei,
            "RIDi_prime": RIDi_prime_msg,
            "IDDRj_prime": IDDRj_prime,
            "r2_prime": r2_prime,
            "Mi": self.Mi,
            "Tu": self.Tu,
        }
    
    def process_drone_response(self, msg3, IDDRj):

        current_time = int(time.time())

        PIDi = msg3["PIDi"]
        Y = msg3["Y"]
        Z = msg3["Z"]
        Ts = msg3["Ts"]
        TDR = msg3["TDR"]

        if abs(current_time - TDR) > 60:
            raise ValueError("Timestamp expired at user")

        PIDi_check = self.h(
            str(self.Ni)
            + str(self.RIDi)
        )

        if PIDi != PIDi_check:
            raise ValueError("PIDi verification failed")

        L = self.h(
            str(self.RIDi)
            + str(self.r2)
            + IDDRj
            + str(self.Tu)
        )

        shared_hash = L ^ Y

        SKUi = self.h(
            str(L)
            + IDDRj
            + str(shared_hash)
            + str(TDR)
        )

        Z_check = self.h(
            str(SKUi)
            + IDDRj
            + str(TDR)
        )

        if Z != Z_check:
            raise ValueError("Drone authentication failed")

        self.SKUi = SKUi

        return SKUi