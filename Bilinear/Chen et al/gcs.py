from charm.toolbox.pairinggroup import PairingGroup, G1, G2, ZR, pair
import hashlib


class GCS:
    def __init__(self):

        self.group = PairingGroup("SS512")
        self.ID_GCS = "GCS"

        self.G1 = G1
        self.G2 = G2
        self.ZR = ZR

        self.p = self.group.order()

        # generators
        self.g = self.group.random(G1)
        self.h = self.group.random(G2)

        # private values
        self.gamma = self.group.random(ZR)
        self.d1 = self.group.random(ZR)
        self.d2 = self.group.random(ZR)

        # w = g^gamma
        self.w = self.g ** self.gamma

        # v = e(g, h)
        self.v = pair(self.g, self.h)

        self.public_params = {
            "group": self.group,
            "G1": self.G1,
            "G2": self.G2,
            "ZR": self.ZR,
            "p": self.p,
            "w": self.w,
            "v": self.v,
            "h": self.h,
            "pair": pair,
            "curve": "SS512"
        }

    def H(self, *values):

        material = "||".join(str(v) for v in values).encode()
        digest = hashlib.sha256(material).hexdigest()
        return self.group.init(ZR, int(digest, 16))
    
    def inv_zr(self, value):
        """
        Modular inverse in Zp.
        """
        value_int = int(value) % int(self.p)
        return self.group.init(self.ZR, pow(value_int, -1, int(self.p)))

    def get_public_parameters(self):
        return self.public_params

    def get_private_state(self):
        return {
            "g": self.g,
            "gamma": self.gamma,
            "d1": self.d1,
            "d2": self.d2
        }
    
    def process_group_uav_registrations(self, registration_msgs):

        if not hasattr(self, "group_uav_registry"):
            self.group_uav_registry = {}

        # First compute all Q_i values
        q_values = {}
        s_values = {}

        for msg in registration_msgs:
            ID_i = msg["ID_i"]
            s_i = msg["s_i"]

            Q_i = self.H(ID_i)

            q_values[ID_i] = Q_i
            s_values[ID_i] = s_i

        # GID = Π H(ID_i)
        GID = self.group.init(self.ZR, 1)
        for Q_i in q_values.values():
            GID = GID * Q_i

        responses = {}

        for ID_i, Q_i in q_values.items():
            s_i = s_values[ID_i]

            # R_i = h ^ s_i
            R_i = self.h ** s_i

            # sk_ID_i = g ^ (1 / (gamma + H(ID_i)))
            denom = self.gamma + Q_i
            denom_inv = self.inv_zr(denom)
            sk_ID_i = self.g ** denom_inv

            # product over j != i of (gamma + H(ID_j))
            product_except_i = self.group.init(self.ZR, 1)

            for ID_j, Q_j in q_values.items():
                if ID_j != ID_i:
                    product_except_i = product_except_i * (self.gamma + Q_j)

            # GID / H(ID_i)
            # gid_div_qi = GID * self.inv_zr(Q_i)

            # rho_i = (1 / gamma) * (product_except_i - GID / Q_i)
            gamma_inv = self.inv_zr(self.gamma)
            # rho_i = gamma_inv * (product_except_i - gid_div_qi)
            qi_div_gid = Q_i * self.inv_zr(GID)

            rho_i = gamma_inv * (product_except_i - qi_div_gid)

            self.group_uav_registry[ID_i] = {
                "Q_i": Q_i,
                "ID_i": ID_i,
                "R_i": R_i,
                "sk_ID_i": sk_ID_i,
                "GID": GID,
                "rho_i": rho_i
            }

            responses[ID_i] = {
                "Q_i": Q_i,
                "R_i": R_i,
                "sk_ID_i": sk_ID_i,
                "GID": GID,
                "rho_i": rho_i,
                "d1": self.d1,
                "d2": self.d2
            }

        return responses
    
    def process_complemental_uav_registration(self, msg):

        ID_A = msg["ID_A"]

        Q_A = self.H(ID_A)

        if not hasattr(self, "complemental_registry"):
            self.complemental_registry = {}

        self.complemental_registry[ID_A] = {
            "Q_A": Q_A
        }

        exponent = self.group.init(self.ZR, 1)

        #
        # Π (gamma + H(ID_i))
        #
        for record in self.group_uav_registry.values():
            exponent *= (self.gamma + record["Q_i"])

        U = self.h ** exponent

        return {
            "Q_A": Q_A,
            "d1": self.d1,
            "d2": self.d2,
            "U": U,
            "ID_GCS": self.ID_GCS
        }