from charm.toolbox.pairinggroup import PairingGroup, G1, ZR, pair
import hashlib
import time


class GroundStation:
    def __init__(self):
        """
        System Setup Phase
        """

        # Bilinear group environment
        self.group = PairingGroup("SS512")

        # G is the additive group, GT is the target multiplicative group
        self.G = G1
        self.P = self.group.random(G1)
        self.q = self.group.order()
        self.e_hat = pair
        self.GT = "GT"
        self.gs_id = "GSk"

        # Ground station private/public key
        self.s = self.group.random(ZR)
        self.T = self.P ** self.s

        # Drone registry: drone_id -> {che_i, res_i, T_i}
        self.drone_registry = {}

        # Public system parameters
        self.public_params = {
            "group": self.group,
            "G": self.G,
            "GT": self.GT,
            "q": self.q,
            "P": self.P,
            "e_hat": self.e_hat,
            "T": self.T,
            "ZR": ZR,
            "curve_name": "SS512"
        }

    def Ha(self, *values):

        material = "||".join(str(v) for v in values)
        return self.group.hash(material, G1)

    def Hb(self, *values):

        material = "||".join(str(v) for v in values).encode()
        digest = hashlib.sha256(material).hexdigest()
        return self.group.init(ZR, int(digest, 16))

    def get_public_parameters(self):
        return self.public_params

    def register_drone(self, drone_id, che_i, res_i):

        T_i = self.P ** res_i

        self.drone_registry[drone_id] = {
            "che_i": che_i,
            "res_i": res_i,
            "T_i": T_i
        }

        return {
            "T_i": T_i
        }

    def get_drone_record(self, drone_id):
        return self.drone_registry.get(drone_id)
    
    def generate_data_request(self):

        

        x = self.group.random(ZR)
        ts = int(time.time())

        # R = xP
        R = self.P ** x

        # DS = s * Ha(GSk || ts || R)
        request_hash = self.Ha(self.gs_id, ts, R)
        DS = request_hash ** self.s

        return {
            "GSk": self.gs_id,
            "ts": ts,
            "R": R,
            "DS": DS
        }
    
    def verify_aggregated_response(self, agg_msg, dreq):
       
        D = agg_msg["D"]
        DS_star = agg_msg["DS_star"]
        drone_ids = agg_msg["drone_ids"]

        if len(D) != len(drone_ids):
            raise ValueError("Mismatch between aggregated data and drone IDs")

        gsk = dreq["GSk"]
        ts = dreq["ts"]
        R = dreq["R"]

        req_hash = self.Ha(gsk, ts, R)

        # Sum of public keys in G
        first_record = self.get_drone_record(drone_ids[0])
        if first_record is None:
            raise ValueError(f"Unknown drone_id: {drone_ids[0]}")

        T_sum = first_record["T_i"]
        for drone_id in drone_ids[1:]:
            record = self.get_drone_record(drone_id)
            if record is None:
                raise ValueError(f"Unknown drone_id: {drone_id}")
            T_sum = T_sum + record["T_i"]

        left = self.e_hat(DS_star, self.P)

        # Product term in GT
        product_term = None
        for drone_id, d_i in zip(drone_ids, D):
            record = self.get_drone_record(drone_id)
            T_i = record["T_i"]
            hb_di = self.Hb(d_i)
            term = self.e_hat(req_hash, T_i) ** hb_di

            if product_term is None:
                product_term = term
            else:
                product_term = product_term * term

        right = self.e_hat(R, T_sum) * product_term

        if left != right:
            raise ValueError("Aggregated signature verification failed at Ground Station")

        return {
            "accepted": True,
            #"D": D
        }