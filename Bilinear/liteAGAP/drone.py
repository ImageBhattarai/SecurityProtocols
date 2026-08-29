import hashlib

class Drone:
    def __init__(self, drone_id, public_params):
        """
        Drone receives public system parameters from the ground station.
        """
        self.drone_id = drone_id

        self.group = public_params["group"]
        self.ZR = public_params["ZR"]
        self.q = public_params["q"]
        self.P = public_params["P"]
        self.T = public_params["T"]
        self.e_hat = public_params["e_hat"]
        self.G = public_params["G"]

        # Stored after setup/registration
        self.che_i = None
        self.res_i = None
        self.T_i = None
        self.GSk = None
        self.last_request = None
        self.last_data = None
        self.last_hb_di = None
        self.last_DS_i = None

    def puf_response(self, che_i):
        return self.group.init(self.ZR, int(che_i) + 1)

    def generate_registration_request(self):

        self.che_i = self.group.random(self.ZR)

        # res_i = che_i + 1
        self.res_i = self.puf_response(self.che_i)

        return {
            "drone_id": self.drone_id,
            "che_i": self.che_i,
            "res_i": self.res_i
        }

    def receive_public_key(self, response_msg):
        self.T_i = response_msg["T_i"]

        # Erase res_i after registration, per paper intent
        self.res_i = None

    def get_private_state(self):
        return {
            "drone_id": self.drone_id,
            "che_i": self.che_i,
            "res_i": self.res_i,
            "T_i": self.T_i
        }
    
    def verify_data_request(self, dreq, max_delay=60):

        import time

        gsk = dreq["GSk"]
        ts = dreq["ts"]
        R = dreq["R"]
        DS = dreq["DS"]

        current_time = int(time.time())

        if abs(current_time - ts) > max_delay:
            raise ValueError("Data request timestamp is obsolete")

        request_hash = self.group.hash(f"{gsk}||{ts}||{R}", self.G)

        left = self.e_hat(DS, self.P)
        right = self.e_hat(request_hash, self.T)

        if left != right:
            raise ValueError("Data request signature verification failed")

        self.GSk = gsk
        self.last_request = dreq

        return {
            "accepted": True
        }
    
    def generate_data_response(self, data_i):

        if self.che_i is None or self.T_i is None:
            raise ValueError("Drone registration state missing")

        if self.last_request is None or self.GSk is None:
            raise ValueError("No valid data request stored in drone")

        d_i = data_i
        ts = self.last_request["ts"]
        R = self.last_request["R"]

        # Hb(d_i)
        hb_di = self.group.init(
            self.ZR,
            int(hashlib.sha256(str(d_i).encode()).hexdigest(), 16)
        )

        # regenerate PUF response from challenge
        res_i = self.puf_response(self.che_i)

        # Ha(GSk || ts || R)
        request_hash = self.group.hash(f"{self.GSk}||{ts}||{R}", self.G)

        # DS_i = res_i * R + res_i * Hb(d_i) * Ha(...)
        term1 = R ** res_i
        term2 = request_hash ** (res_i * hb_di)
        DS_i = term1 + term2

        self.last_data = d_i
        self.last_hb_di = hb_di
        self.last_DS_i = DS_i

        return {
            "drone_id": self.drone_id,
            "d_i": d_i,
            "DS_i": DS_i
        }