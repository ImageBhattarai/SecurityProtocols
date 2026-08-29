# merkle_tree.py

import hashlib


class MerkleTree:
    def __init__(self, leaves):
        self.leaves = leaves
        self.tree = []

    def hash_data(self, data):
        return hashlib.sha256(str(data).encode()).hexdigest()

    def build_tree(self):
        current_level = self.leaves[:]
        self.tree.append(current_level)

        while len(current_level) > 1:
            next_level = []

            for i in range(0, len(current_level), 2):
                left = current_level[i]
                right = current_level[i + 1] if i + 1 < len(current_level) else left
                parent = self.hash_data(left + right)
                next_level.append(parent)

            current_level = next_level
            self.tree.append(current_level)

        return self.tree[-1][0]

    def generate_proof(self, leaf):
        proof = []
        index = self.leaves.index(leaf)

        for level in self.tree[:-1]:
            sibling_index = index + 1 if index % 2 == 0 else index - 1

            if sibling_index >= len(level):
                sibling_index = index

            proof.append({
                "sibling": level[sibling_index],
                "position": "right" if index % 2 == 0 else "left"
            })

            index = index // 2

        return proof

    def generate_all_proofs(self):
        proofs = {}

        for leaf in self.leaves:
            proofs[leaf] = self.generate_proof(leaf)

        return proofs
    

    @staticmethod
    def verify_proof(leaf, proof, root):
        current_hash = leaf

        for item in proof:
            sibling = item["sibling"]

            if item["position"] == "right":
                current_hash = hashlib.sha256(
                    str(current_hash + sibling).encode()
                ).hexdigest()
            else:
                current_hash = hashlib.sha256(
                    str(sibling + current_hash).encode()
                ).hexdigest()

        return current_hash == root