from charm.toolbox.pairinggroup import PairingGroup, G1, ZR, pair
import hashlib


class NetworkManager:
    def __init__(self):
        # Bilinear pairing group
        self.group = PairingGroup('SS512')

        # Generator in G1
        self.P = self.group.random(G1)

        # Order q
        self.q = self.group.order()

        # Generator in G2/GT from bilinear map
        self.g = pair(self.P, self.P)

        # NM master secret s ∈ Zq*
        self.s = self.group.random(ZR)

        # NM public key Q_NM = s·P
        self.Q_NM = self.P ** self.s

        # Paper lists r in public params, but it is not defined yet
        self.r = None

        # Published system parameters
        self.public_params = {
            "group": self.group,
            "G1": G1,
            "ZR": ZR,
            "q": self.q,
            "P": self.P,
            "g": self.g,
            "Q_NM": self.Q_NM,
            "r": self.r,
            "curve_name": "SS512",
            "curve_desc": "Pairing-friendly bilinear group"
        }

        # Registration stores
        self.client_registry = {}
        self.ap_registry = {}

    def h(self, value):
        digest = hashlib.sha256(str(value).encode()).hexdigest()
        return self.group.init(ZR, int(digest, 16))

    def h1(self, value):

        return self.group.hash(str(value), G1)

    def get_public_parameters(self):

        return self.public_params

    def verify_client_identity(self, cid):
        return cid is not None and str(cid).strip() != ""

    def assign_access_right(self, cid):
        return "general"

    def register_client(self, cid):
        """
        Registration of Client
        """
        if not self.verify_client_identity(cid):
            raise ValueError("Invalid client identity")

        right_c = self.assign_access_right(cid)

        # S_ID = h1(Cid || right_c)
        sid_input = f"{cid}|{right_c}"
        S_ID = self.h1(sid_input)

        # Q_ID = s · S_ID
        Q_ID = S_ID ** self.s

        # r_c ∈ Zq*
        r_c = self.group.random(ZR)

        registration_record = {
            "Cid": cid,
            "right_c": right_c,
            "S_ID": S_ID,
            "Q_ID": Q_ID,
            "r_c": r_c
        }

        self.client_registry[cid] = registration_record
        return registration_record

    def get_registered_client_record(self, cid):
        return self.client_registry.get(cid)

    def verify_ap_identity(self, apid):
        return apid is not None and str(apid).strip() != ""

    def register_ap(self, apid):

        if not self.verify_ap_identity(apid):
            raise ValueError("Invalid AP identity")

        # y = h(APid)
        y = self.h(apid)

        # d ∈ Zq*
        d = self.group.random(ZR)

        # y_AP = y · d
        y_AP = y * d

        # q_AP = g ^ y_AP
        q_AP = self.g ** y_AP

        # Q_AP interpreted as y_AP · s · P  (group-consistent implementation)
        Q_AP = self.P ** (self.s * y_AP)

        registration_record = {
            "APid": apid,
            "y": y,
            "d": d,
            "y_AP": y_AP,
            "q_AP": q_AP,
            "Q_AP": Q_AP
        }

        self.ap_registry[apid] = registration_record
        return registration_record

    def get_registered_ap_record(self, apid):
        return self.ap_registry.get(apid)