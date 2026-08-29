# drone.py
import time
import hashlib

class Drone:

    def __init__(self, public_params=None):
        self.IDDRj = None
        self.RIDDRj = None

        if public_params:
            self.h = public_params["h"]

    def store_predeployment_data(self, IDDRj, RIDDRj):
        """
        Store {IDDRj, RIDDRj} in drone memory
        """
        self.IDDRj = IDDRj
        self.RIDDRj = RIDDRj

    def process_gss_message(self, msg2):
   
        current_time = int(time.time())

        PIDi = msg2["PIDi"]
        PIDDRj = msg2["PIDDRj"]
        W_prime = msg2["W_prime"]
        V_prime = msg2["V_prime"]
        Ts = msg2["Ts"]

        if abs(current_time - Ts) > 60:
            raise ValueError("Timestamp expired at drone")

        PIDDRj_check = self.h(
            str(self.RIDDRj)
            + str(Ts)
            + self.IDDRj
        )

        if PIDDRj != PIDDRj_check:
            raise ValueError("Drone PID verification failed")

        V = self.RIDDRj ^ V_prime

        W_check = self.h(
            str(self.RIDDRj)
            + str(V)
            + str(Ts)
        )

        if (W_prime ^ self.RIDDRj) != W_check:
            raise ValueError("Drone W verification failed")

        TDR = int(time.time())

        shared_hash = self.h(
            str(self.RIDDRj)
            + str(V)
            + str(Ts)
        )

        SKDRj = self.h(
            str(V)
            + self.IDDRj
            + str(shared_hash)
            + str(TDR)
        )

        Y = V ^ shared_hash

        Z = self.h(
            str(SKDRj)
            + self.IDDRj
            + str(TDR)
        )

        self.SKDRj = SKDRj

        return {
            "PIDi": PIDi,
            "Y": Y,
            "Z": Z,
            "Ts": Ts,
            "TDR": TDR,
        }