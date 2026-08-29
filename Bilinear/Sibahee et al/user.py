import secrets
import hashlib


class User:
    def __init__(self, user_id, password, public_params):

        self.ID_U = user_id
        self.PW_U = password

        self.group = public_params["group"]
        self.ZR = public_params["ZR"]
        self.q = public_params["q"]
        self.Pa = public_params["Pa"]
        self.gamma = public_params["gamma"]

        # Registration secrets / local state
        self.delta = None
        self.epsilon = None
        self.MID_U = None
        self.MPW_U = None
        self.A_f = None
        self.A4 = None

        self.B_f = None
        self.B2 = None
        self.B3 = None

    def h(self, *values):

        material = "||".join(str(v) for v in values).encode()
        digest = hashlib.sha256(material).hexdigest()
        return self.group.init(self.ZR, int(digest, 16))

    def xor_zr(self, a, b):

        return self.group.init(self.ZR, int(a) ^ int(b))

    def generate_registration_request(self):

        self.delta = self.group.random(self.ZR)
        self.epsilon = self.group.random(self.ZR)

        self.MID_U = self.h(self.ID_U, self.delta)
        self.MPW_U = self.h(self.PW_U, self.delta)

        self.A_f = self.xor_zr(self.MPW_U, self.epsilon)

        return {
            "MID_U": self.MID_U,
            "A_f": self.A_f
        }

    def get_private_state(self):
        """
        Debug/helper only.
        """
        return {
            "ID_U": self.ID_U,
            "PW_U": self.PW_U,
            "delta": self.delta,
            "epsilon": self.epsilon,
            "MID_U": self.MID_U,
            "MPW_U": self.MPW_U,
            "A_f": self.A_f,
            "A4": self.A4,
            "B_f": self.B_f,
            "B2": self.B2,
            "B3": self.B3
        }
    
    def receive_registration_response(self, response_msg):

        self.A4 = response_msg["A4"]

    def finalize_registration(self):
        if self.A4 is None:
            raise ValueError("A4 missing; cannot finalize registration")

        if self.delta is None or self.epsilon is None:
            raise ValueError("delta/epsilon missing; cannot finalize registration")

        if self.MID_U is None or self.MPW_U is None:
            raise ValueError("MID_U/MPW_U missing; cannot finalize registration")

        id_pw_hash = self.h(self.ID_U, self.PW_U)
        self.B_f = self.xor_zr(id_pw_hash, self.delta)

        self.B2 = self.xor_zr(self.A4, self.delta)

        mid_mpw_hash = self.h(self.MID_U, self.MPW_U)
        self.B3 = self.xor_zr(self.epsilon, mid_mpw_hash)

        # Step 4: erase A4 after deriving stored values
        self.A4 = None

    def generate_login_request(self, input_id, input_password):

        if self.B_f is None or self.B2 is None or self.B3 is None:
            raise ValueError("Smart device values B_f/B2/B3 are missing")

        if input_id != self.ID_U or input_password != self.PW_U:
            raise ValueError("Invalid user identity or password")

        return {
            "B_f": self.B_f,
            "B2": self.B2,
            "B3": self.B3
        }