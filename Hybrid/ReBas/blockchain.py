# blockchain.py

import hashlib
import time


class Blockchain:
    def __init__(self):
        self.blocks = []

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()

    def create_genesis_block(self, genesis_data):
        block = {
            "index": 0,
            "timestamp": time.time(),
            "data": genesis_data,
            "previous_hash": "0",
        }

        block["hash"] = self.hash_data(block)

        self.blocks.append(block)

        return block
    

    def read_ground_station_public_key(self, station_id):
        genesis_data = self.blocks[0]["data"]
        return genesis_data["ground_station_public_keys"][station_id]
    
    def read_drone_transaction(self, pid):
        for block in self.blocks:
            if isinstance(block, dict) and block.get("PIDi") == pid:
                return block

        raise ValueError("Drone transaction not found")