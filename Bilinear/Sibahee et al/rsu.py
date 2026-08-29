import hashlib

class RSU:
    def __init__(self, rsu_id, public_params):

        self.ID_R = rsu_id

        self.group = public_params["group"]
        self.ZR = public_params["ZR"]
        self.q = public_params["q"]
        self.Pa = public_params["Pa"]
        self.Pm = public_params["Pm"]
        self.gamma = public_params["gamma"]
        self.bf = public_params["bf"]

        self.r5 = None
        self.D2 = None
        self.D3 = None
        self.D4 = None
        self.r6 = None
        self.rho = None
        self.D5 = None
        self.E1 = None
        self.r8 = None
        self.F5 = None
        self.G1 = None
        self.G2 = None
        self.G3 = None
        self.G4 = None
        self.SK_R = None
        self.T3 = None

    def generate_registration_request(self):

        self.r5 = self.group.random(self.ZR)
        self.D2 = self.Pa ** self.r5

        return {
            "ID_R": self.ID_R,
            "D2": self.D2
        }

    def h(self, *values):
        material = "||".join(str(v) for v in values).encode()
        digest = hashlib.sha256(material).hexdigest()
        return self.group.init(self.ZR, int(digest, 16))


    def xor_zr(self, a, b):
        return self.group.init(self.ZR, int(a) ^ int(b))

    def get_private_state(self):

        return {
            "ID_R": self.ID_R,
            "r5": self.r5,
            "D2": self.D2,
            "D3": self.D3,
            "D4": self.D4,
            "r6": self.r6,
            "rho": self.rho,
            "D5": self.D5,
            "E1": self.E1
        }
    
    def receive_registration_response(self, response_msg):
        self.D3 = response_msg["D3"]
        self.D4 = response_msg["D4"]

    def finalize_registration(self):
        
        if self.D4 is None or self.D3 is None:
            raise ValueError("RSU registration response from RA missing")

        if self.D2 is None:
            raise ValueError("RSU local D2 missing")

        self.r6 = self.group.random(self.ZR)

        # rho = D4 + r6
        self.rho = self.D4 + self.r6

        # D5 = r6 · Pa
        self.D5 = self.Pa ** self.r6

        # E1 = rho · Pa
        self.E1 = self.Pa ** self.rho

        # Forward D2 to OBU for storage
        return {
            "D2": self.D2
        }
 
    def process_obu_authentication(self, M1, obu):


        E4 = M1["E4"]
        F1 = M1["F1"]
        F2 = M1["F2"]
        T1 = M1["T1"]

        import time
        T2 = int(time.time())

        if abs(T2 - T1) > 60:
            raise ValueError("Timestamp not fresh")

        if obu.E2 is None or obu.B4 is None or obu.C3 is None or obu.A5 is None:
            raise ValueError("OBU state incomplete for RSU verification")

        # Segemtation fault slightly changed logic
        expected_f1_material = self.h(obu.B4, obu.r3, obu.C3, obu.E2, obu.A5, T1)

        recovered_f1_side = self.xor_zr(F1, self.h(E4))

        if recovered_f1_side != expected_f1_material:
            raise ValueError("OBU authentication failed at RSU (F1 mismatch)")

        # Continue with step 3
        self.r8 = self.group.random(self.ZR)
        self.T3 = int(time.time())

        self.F5 = self.Pa ** self.r8

        self.G1 = self.h(obu.E2 ** self.r8, obu.B4, self.gamma, obu.r3)

        G2_group_hash = self.h(self.gamma, obu.ID_B, obu.C3)
        self.G2 = G2_group_hash

        self.G3 = self.xor_zr(self.G1, self.G2)

        F4_group_hash = self.h(self.E1, obu.B4)
        self.G4 = self.xor_zr(F4_group_hash, self.G2)

        self.SK_R = self.h(obu.ID_B, self.ID_R, F4_group_hash, self.G1, self.G2, obu.A5, self.T3)

        return {
            "G3": self.G3,
            "G4": self.G4,
            "F5": self.F5,
            "T3": self.T3
        }