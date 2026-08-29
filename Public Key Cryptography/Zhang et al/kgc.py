import hashlib
import secrets


class KGC:
    def __init__(self):

        self.q = 2**256 - 189

        # Chebyshev seed z
        self.z = secrets.randbelow(self.q - 1) + 1

        # Master secret
        self.s = secrets.randbelow(self.q - 1) + 1

        # Master public key Ts(z)
        self.Ts_z = self.chebyshev(self.s, self.z)


    def chebyshev(self, n, x):
        return pow(x, n, self.q)


    def h(self, data: str) -> int:
        digest = hashlib.sha256(data.encode()).hexdigest()
        return int(digest, 16) % self.q


    def HMAC(self, data: str) -> bytes:
        key = str(self.s).encode()
        return hashlib.pbkdf2_hmac("sha256", data.encode(), key, 1000)


    def ENC(self, message: bytes) -> bytes:
        key = hashlib.sha256(str(self.s).encode()).digest()
        return bytes(m ^ key[i % len(key)] for i, m in enumerate(message))

    def DEC(self, ciphertext: bytes) -> bytes:
        return self.ENC(ciphertext)  # XOR symmetric

    # -----------------------------
    # Public parameters
    # -----------------------------
    def get_public_params(self):
        return {
            "q": self.q,
            "z": self.z,
            "Ts_z": self.Ts_z,
            "h": self.h,
            "HMAC": self.HMAC,
            "ENC": self.ENC,
            "DEC": self.DEC,
        }
    
    def process_parameterization_request(self, request):

        IDA = request["IDA"]
        PKA = request["PKA"]

        nA = secrets.randbelow(self.q - 1) + 1

        alphaA = self.h(IDA + str(nA))

        T_alphaA_PKA = self.chebyshev(alphaA, PKA)

        snA = self.chebyshev(self.s, T_alphaA_PKA)

        return {
            "alphaA": alphaA,
            "snA": snA,
        }