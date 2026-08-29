from charm.toolbox.pairinggroup import PairingGroup, G1, ZR, pair
import hashlib


class RegistrationAuthority:
    def __init__(self):

        # Bilinear pairing environment
        self.group = PairingGroup("SS512")


        self.phi = "SS512"

        # Cyclic additive group Ga
        self.Ga = G1

        # Generator Pa in Ga
        self.Pa = self.group.random(G1)

        # Order q
        self.q = self.group.order()

        self.bf = pair

        # Pm = bf(Pa, Pa)
        self.Pm = self.bf(self.Pa, self.Pa)

        self.Gm = "GT"

        # RA secret key v ∈ Zq*
        self.v = self.group.random(ZR)

        # Public key gamma = vPa
        self.gamma = self.Pa ** self.v
        self.A5 = None

        # Published parameter set
        self.public_params = {
            "phi": self.phi,
            "Ga": self.Ga,
            "Gm": self.Gm,
            "q": self.q,
            "Pa": self.Pa,
            "Pm": self.Pm,
            "gamma": self.gamma,
            "bf": self.bf,
            "hash_name": "sha256",
            "group": self.group,
            "ZR": ZR,
        }

        self.user_database = {}

    def h(self, *values):

        material = "||".join(str(v) for v in values).encode()
        digest = hashlib.sha256(material).hexdigest()
        return self.group.init(ZR, int(digest, 16))
    
    def xor_zr(self, a, b):

        return self.group.init(ZR, int(a) ^ int(b))

    def get_public_parameters(self):

        return self.public_params
    
    def process_user_registration(self, registration_msg):
    
        mid_u = registration_msg["MID_U"]
        a_f = registration_msg["A_f"]

        # r_f ∈ Zq*
        r_f = self.group.random(ZR)

        # A2 = Pa · r_f
        A2 = self.Pa ** r_f

        # A3 = h(A2 || MID_U || A_f)
        A3 = self.h(A2, mid_u, a_f)

        # Adapt A2 into ZR before XOR
        A2_h = self.h(A2)
        A4 = self.xor_zr(A2_h, mid_u)

        # A5 = h(A_f || A3 || A4)
        A5 = self.h(a_f, A3, A4)

        record = {
            "A3": A3,
            "A4": A4,
            "A5": A5
        }

        self.user_database[str(mid_u)] = record

        return {
            "A4": A4
        }

    def finalize_user_registration(self, registration_msg):

        mid_u = registration_msg["MID_U"]
        key = str(mid_u)

        if key in self.user_database:
            a4_value = self.user_database[key].get("A4")
            a5_value = self.user_database[key].get("A5")
            self.user_database[key] = {
                "A4": a4_value,
                "A5": a5_value
            }

    def process_obu_registration(self, registration_msg):
 
        id_b = registration_msg["ID_B"]

        if not self.user_database:
            raise ValueError("RA does not have stored A4/A5 values for OBU registration")

        first_user_key = next(iter(self.user_database))
        a4 = self.user_database[first_user_key]["A4"]
        a5 = self.user_database[first_user_key]["A5"]

        r3 = self.group.random(ZR)

        # B5 = r3 · Pa
        B5 = self.Pa ** r3

        # C1 = v h(ID_B)
        c1_hash = self.h(id_b)
        C1 = self.v * c1_hash

        # C2 = v r3
        C2 = self.v * r3

        return {
            "C2": C2,
            "C1": C1,
            "r3": r3,
            "A4": a4,
            "A5": a5,
            "B5": B5
        }
    
    def finalize_obu_registration(self):

        for key in list(self.user_database.keys()):
            self.user_database[key] = {}

    def process_rsu_registration(self, registration_msg):
        id_r = registration_msg["ID_R"]
        D2 = registration_msg["D2"]

        h_id_r = self.h(id_r)

        denom = h_id_r + self.v
        denom_int = int(denom) % int(self.q)

        if denom_int == 0:
            raise ValueError("Invalid denominator while computing D3")

        denom_inv = self.group.init(ZR, pow(denom_int, -1, int(self.q)))

        # D3 = (h(ID_R) + v)^(-1) · P_a
        D3 = self.Pa ** denom_inv

        # Pairing-based adaptation for D4
        pairing_term = self.bf(D2, self.gamma)
        D4 = self.h(id_r, D2, pairing_term)

        return {
            "D3": D3,
            "D4": D4
        }