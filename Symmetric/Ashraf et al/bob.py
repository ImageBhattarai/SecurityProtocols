# bob.py
from dataclasses import dataclass
from crypto_utils import rand_nonzero, derive_session_key, hmac_sha256, ks_to_bytes

@dataclass
class Bob:
    id_b: str
    n1: int
    n2: int
    ip: str

    def compute_rb(self, nb_bits: int = 64) -> tuple[int, int]:
        # Algorithm 1 steps 10,14,15 
        nb = rand_nonzero(nb_bits)
        B = (nb * self.n1) + self.n1
        rb = (B * self.n2) + self.n1 + self.n2
        return rb, nb

    def extract_na_from_ra(self, ra: int) -> int:
        rA = ra - (self.n1 + self.n2)
        na = (rA // (self.n1 * self.n2)) - 1
        return na

    def make_hmac(self, n_local: int, ks: int) -> bytes:
        ks_bytes = ks_to_bytes(ks)
        msg = (self.ip + "|" + str(n_local)).encode("utf-8")
        return hmac_sha256(ks_bytes, msg)

    def verify_hmac(self, peer_ip: str, peer_n: int, ks: int, peer_hmac: bytes) -> bool:
        ks_bytes = ks_to_bytes(ks)
        msg = (peer_ip + "|" + str(peer_n)).encode("utf-8")
        expected = hmac_sha256(ks_bytes, msg)
        return expected == peer_hmac
