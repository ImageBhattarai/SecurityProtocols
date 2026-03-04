# alice.py
from dataclasses import dataclass
from crypto_utils import rand_nonzero, derive_session_key, hmac_sha256, ks_to_bytes

@dataclass
class Alice:
    id_a: str
    n1: int
    n2: int
    ip: str  # used in Eq. (6) HMAC

    def compute_ra(self, na_bits: int = 64) -> tuple[int, int]:
        # Algorithm 1 steps 3,7,8 
        na = rand_nonzero(na_bits)
        A = (na * self.n1) + self.n1
        ra = (A * self.n2) + self.n1 + self.n2
        return ra, na

    def extract_nb_from_rb(self, rb: int) -> int:
        # Algorithm 1 steps 17-18
        rB = rb - (self.n1 + self.n2)
        nb = (rB // (self.n1 * self.n2)) - 1
        return nb

    def make_hmac(self, n_local: int, ks: int) -> bytes:
        # Eq. (6): HMAC_A/B = SHA-256(IP || N_A/B, KS)
        ks_bytes = ks_to_bytes(ks)
        msg = (self.ip + "|" + str(n_local)).encode("utf-8")
        return hmac_sha256(ks_bytes, msg)

    def verify_hmac(self, peer_ip: str, peer_n: int, ks: int, peer_hmac: bytes) -> bool:
        ks_bytes = ks_to_bytes(ks)
        msg = (peer_ip + "|" + str(peer_n)).encode("utf-8")
        expected = hmac_sha256(ks_bytes, msg)
        return expected == peer_hmac
