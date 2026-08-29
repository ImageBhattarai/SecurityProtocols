class Blockchain:
    def __init__(self):
        self.drone_registry = {}

    def register_drone(self, pid_drone):
        self.drone_registry[pid_drone] = {
            "status": "active"
        }

    def get_drone_status(self, pid_drone):
        return self.drone_registry.get(pid_drone, None)
    

    def store_user_merkle_root(self, index_j, root_j, timestamp):
        if not hasattr(self, "user_merkle_roots"):
            self.user_merkle_roots = {}

        self.user_merkle_roots[index_j] = {
            "Rootj": root_j,
            "timestamp": timestamp
        }


    def get_user_merkle_root(self, index_j):
        return self.user_merkle_roots.get(index_j)

    def get_drone_commitment(self, pid_drone):
        return self.drone_commitments.get(pid_drone)

    def store_drone_commitment(self, pid_drone, c_dri):
        if not hasattr(self, "drone_commitments"):
            self.drone_commitments = {}

        self.drone_commitments[pid_drone] = c_dri