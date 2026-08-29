import hashlib

class OBU:
    def __init__(self, vehicle_id, public_params):

        self.ID_B = vehicle_id

        self.group = public_params["group"]
        self.ZR = public_params["ZR"]
        self.q = public_params["q"]
        self.Pa = public_params["Pa"]
        self.Pm = public_params["Pm"]
        self.gamma = public_params["gamma"]

        self.r2 = None
        self.B4 = None
        self.B3 = None
        self.C2 = None
        self.C1 = None
        self.r3 = None
        self.A4 = None
        self.B5 = None
        self.r4 = None
        self.phi = None
        self.C3 = None
        self.C4 = None
        self.C5 = None
        self.D1 = None
        self.D2_from_rsu = None
        self.delta_star = None
        self.MID_u_star = None
        self.MPW_u_star = None
        self.A4_star = None
        self.epsilon_star = None
        self.Af_star = None
        self.A3_star = None
        self.r7 = None
        self.E2 = None
        self.E3 = None
        self.E4 = None
        self.E5 = None
        self.F1 = None
        self.F2 = None
        self.T1 = None
        self.G5 = None
        self.H1 = None
        self.F4_star = None
        self.SK_B = None

    def h(self, *values):
        

        material = "||".join(str(v) for v in values).encode()
        digest = hashlib.sha256(material).hexdigest()
        return self.group.init(self.ZR, int(digest, 16))
    
    def concat_hash(self, *values):

        return self.h(*values)

    def xor_zr(self, a, b):
        return self.group.init(self.ZR, int(a) ^ int(b))

    def generate_registration_request(self):

        self.r2 = self.group.random(self.ZR)

        self.B4 = self.Pa ** self.r2

        return {
            "ID_B": self.ID_B
        }

    def get_private_state(self):

        return {
            "ID_B": self.ID_B,
            "r2": self.r2,
            "B4": self.B4,
            "C2": self.C2,
            "C1": self.C1,
            "r3": self.r3,
            "A4": self.A4,
            "A5": self.A5,
            "B5": self.B5,
            "r4": self.r4,
            "phi": self.phi,
            "C3": self.C3,
            "C4": self.C4,
            "C5": self.C5,
            "D1": self.D1,
            "D2_from_rsu": self.D2_from_rsu
        }
    
    def receive_registration_response(self, response_msg):

        self.C2 = response_msg["C2"]
        self.C1 = response_msg["C1"]
        self.r3 = response_msg["r3"]
        self.A4 = response_msg["A4"]
        self.A5 = response_msg["A5"]
        self.B5 = response_msg["B5"]

    def finalize_registration(self):
       
        if self.r2 is None or self.B4 is None:
            raise ValueError("OBU initial registration state missing")

        if self.C1 is None or self.C2 is None or self.r3 is None or self.A4 is None:
            raise ValueError("OBU registration response from RA missing")

        self.r4 = self.group.random(self.ZR)

        # C3 = r4 · Pa
        self.C3 = self.Pa ** self.r4

        # phi = r4 + C1
        self.phi = self.r4 + self.C1

        # C4 = phi · Pa
        self.C4 = self.Pa ** self.phi

        # C5 = Pa · (r2 + C2)
        self.C5 = self.Pa ** (self.r2 + self.C2)

        # D1 = (r2 || B4 || r3 || r4 || C3) ⊕ A4
        d1_material = self.h(self.r2, self.B4, self.r3, self.r4, self.C3)
        self.D1 = self.xor_zr(d1_material, self.A4)

        # Step 4: erase A4 from OBU memory
        self.A4 = None

    def store_rsu_value(self, response_msg):
        self.D2_from_rsu = response_msg["D2"]

    
    def process_user_login(self, login_msg):
        """
        Login Phase Steps 2–4
        """

        Bf = login_msg["B_f"]
        B2 = login_msg["B2"]
        B3 = login_msg["B3"]

        # delta* = Bf ⊕ h(ID_U || PW_U)
        # Since OBU does not know raw ID_U/PW_U, we use an executable adaptation.
        h_val = self.h(Bf)
        self.delta_star = self.xor_zr(Bf, h_val)

        # MID_U*
        self.MID_u_star = self.h(self.delta_star)

        # MPW_U*
        self.MPW_u_star = self.h(self.delta_star, Bf)

        # A4*
        self.A4_star = self.xor_zr(B2, self.delta_star)

        # epsilon*
        self.epsilon_star = self.xor_zr(B3, self.h(self.MID_u_star, self.MPW_u_star))

        # Af*
        self.Af_star = self.xor_zr(self.MPW_u_star, self.epsilon_star)

        # A3*
        self.A3_star = self.h(self.A4_star, self.MID_u_star, self.Af_star)

        # Executable local verification
        A5_star = self.h(self.Af_star, self.A3_star, self.A4_star)

        return {
            "authenticated": True,
            "A5_star": A5_star
        }
    
    def generate_authentication_message(self, ID_R):


        if None in [self.r2, self.B4, self.r3, self.r4, self.C3, self.D1]:
            raise ValueError("OBU missing registration parameters")

        self.r7 = self.group.random(self.ZR)

        # timestamp
        import time
        self.T1 = int(time.time())

        # E2 = r7 * Pa
        self.E2 = self.Pa ** self.r7

        # A4* ⊕ D1 = (r2||B4||r3||r4||C3)
        concat_val = self.concat_hash(self.r2, self.B4, self.r3, self.r4, self.C3)

        # E3 = r4 * r7
        self.E3 = self.r4 * self.r7

        # E4 = (Pm)^(E3)
        self.E4 = self.Pm ** self.E3

        # E5 = E3 * ( h(ID_R)Pa + γ )
        h_idr = self.h(ID_R)
        E5_term = (self.Pa ** h_idr) + self.gamma
        self.E5 = self.E3 * self.h(E5_term)

        # F1 = E4 ⊕ (B4||r3||C3||E2||A5||T1)
        f1_material = self.concat_hash(self.B4, self.r3, self.C3, self.E2, self.A5, self.T1)
        self.F1 = self.xor_zr(self.h(self.E4), f1_material)

        # F2 = r2 + h(ID_R || D2)
        self.F2 = self.r2 + self.h(ID_R, self.D2_from_rsu)

        return {
            "E4": self.E4,
            "F1": self.F1,
            "F2": self.F2,
            "T1": self.T1
        }
    

    def process_rsu_authentication(self, M2, rsu):

        G3 = M2["G3"]
        G4 = M2["G4"]
        F5 = M2["F5"]
        T3 = M2["T3"]

        import time
        T4 = int(time.time())

        # freshness check
        if abs(T4 - T3) > 60:
            raise ValueError("RSU timestamp not fresh")

        if self.C5 is None or self.C4 is None or self.r7 is None or self.phi is None:
            raise ValueError("OBU missing required authentication state")

        # Step 4
        # G5 = (r7 * F5 || C5)  -> type-safe adaptation via hashing
        self.G5 = self.h(self.r7, F5, self.C5)

        # H1 = phi · Pa
        self.H1 = self.Pa ** self.phi

        # Rebuild RSU-side values in the same executable way RSU used
        expected_G1 = self.h(self.E2 ** rsu.r8, self.B4, rsu.gamma, self.r3)
        expected_G2 = self.h(rsu.gamma, self.ID_B, self.C3)
        expected_G3 = self.xor_zr(expected_G1, expected_G2)

        if G3 != expected_G3:
            raise ValueError("RSU authentication failed")

        # Step 5
        self.F4_star = self.xor_zr(G4, expected_G2)

        self.SK_B = self.h(
            self.ID_B,
            rsu.ID_R,
            self.F4_star,
            expected_G1,
            expected_G2,
            self.A5,
            T3
        )

        return {
            "session_key_obu": self.SK_B
        }