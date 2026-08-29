import hashlib


class AggregationDrone:
    def __init__(self, agg_id, public_params):
        """
        Aggregation drone receives public system parameters.
        """
        self.agg_id = agg_id

        self.group = public_params["group"]
        self.G = public_params["G"]
        self.GT = public_params["GT"]
        self.ZR = public_params["ZR"]
        self.q = public_params["q"]
        self.P = public_params["P"]
        self.e_hat = public_params["e_hat"]
        self.T = public_params["T"]

        self.accepted_responses = []
        self.aggregated_data = None
        self.aggregated_signature = None

    def Ha(self, *values):

        material = "||".join(str(v) for v in values)
        return self.group.hash(material, self.G)

    def Hb(self, *values):

        material = "||".join(str(v) for v in values).encode()
        digest = hashlib.sha256(material).hexdigest()
        return self.group.init(self.ZR, int(digest, 16))

    def verify_single_response(self, drep_i, gs, dreq):

        drone_id = drep_i["drone_id"]
        d_i = drep_i["d_i"]
        DS_i = drep_i["DS_i"]

        record = gs.get_drone_record(drone_id)
        if record is None:
            raise ValueError(f"Unknown drone_id: {drone_id}")

        T_i = record["T_i"]

        gsk = dreq["GSk"]
        ts = dreq["ts"]
        R = dreq["R"]

        hb_di = self.Hb(d_i)
        req_hash = self.Ha(gsk, ts, R)

        left = self.e_hat(DS_i, self.P)
        right = self.e_hat(R, T_i) * (self.e_hat(req_hash, T_i) ** hb_di)

        return left == right

    def verify_and_aggregate(self, other_dreps, own_drep, gs, dreq):
        accepted = []

        for drep in other_dreps:
            if self.verify_single_response(drep, gs, dreq):
                accepted.append(drep)

        # Add aggregation drone's own response
        if not self.verify_single_response(own_drep, gs, dreq):
            raise ValueError("Aggregation drone's own response verification failed")

        accepted.append(own_drep)

        if not accepted:
            raise ValueError("No valid drone responses to aggregate")

        D = [item["d_i"] for item in accepted]
        drone_ids = [item["drone_id"] for item in accepted]

        DS_star = accepted[0]["DS_i"]
        for item in accepted[1:]:
            DS_star = DS_star + item["DS_i"]

        self.accepted_responses = accepted
        self.aggregated_data = D
        self.aggregated_signature = DS_star

        return {
            "D": D,
            "DS_star": DS_star,
            "drone_ids": drone_ids
        }