# third_party_server.py
from dataclasses import dataclass
from crypto_utils import rand_nonzero

@dataclass(frozen=True)
class RegistrationBundle:
    id_alice: str
    id_bob: str
    n1: int
    n2: int

class ThirdPartyServer:

    def register(self, id_alice: str, id_bob: str, n_bits: int = 64) -> RegistrationBundle:
        n1 = rand_nonzero(n_bits)
        n2 = rand_nonzero(n_bits)
        return RegistrationBundle(id_alice=id_alice, id_bob=id_bob, n1=n1, n2=n2)
