# ca.py
import secrets
import hashlib

class CA:
    def __init__(self):
        # Master secret K (128-bit) used to compute Tj
        self.K = secrets.randbits(128)

        # DB: ID -> state
        # state contains: Kp_minus_1, Kp, Kc, D_CA_G
        self.devices = {}
        self.ID_CA = self._id_to_128("CA")


    # -------- helpers (kept inside the entity file) -------- #
    @staticmethod
    def _rand128() -> int:
        return secrets.randbits(128)

    @staticmethod
    def _mask128(x: int) -> int:
        return x & ((1 << 128) - 1)

    @staticmethod
    def _puf(x: int) -> int:
        return CA._mask128(x + 1)

    @classmethod
    def PF(cls, challenge: int) -> int:
        # PF(CF) = puf(CF + 1)
        return cls._puf(cls._mask128(challenge + 1))

    @classmethod
    def PD1(cls, challenge: int) -> int:
        # PD^1(C) (reconfigurable PUF in state 1) — same simplified rule for now
        return cls._puf(cls._mask128(challenge + 1))

    @staticmethod
    def _id_to_128(s: str) -> int:
        digest = hashlib.sha256(s.encode("utf-8")).digest()
        return int.from_bytes(digest[:16], "big")

    @staticmethod
    def _xor_bytes(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    @classmethod
    def _keystream(cls, key_128: int, nbytes: int) -> bytes:
        out = b""
        counter = 0
        key_b = cls._int128_to_bytes(key_128)
        while len(out) < nbytes:
            ctr_b = counter.to_bytes(4, "big")
            out += hashlib.sha256(key_b + ctr_b).digest()
            counter += 1
        return out[:nbytes]

    @classmethod
    def decrypt_under_k(cls, key_128: int, ciphertext: bytes) -> bytes:
        ks = cls._keystream(key_128, len(ciphertext))
        return cls._xor_bytes(ciphertext, ks)

    @classmethod
    def encrypt_under_k(cls, key_128: int, plaintext: bytes) -> bytes:
        ks = cls._keystream(key_128, len(plaintext))
        return cls._xor_bytes(plaintext, ks)


    # -------- protocol steps (Fig registration) -------- #
    def generate_CF0_CF1(self) -> dict:
        """
        CA generates CF0, CF1 (128-bit), and sends PF(CF0), PF(CF1) to IoT.
        """
        CF0 = self._rand128()
        CF1 = self._rand128()
        msg = {
            "CF0": CF0,
            "CF1": CF1,
            "PF_CF0": self.PF(CF0),
            "PF_CF1": self.PF(CF1),
        }
        return msg

    def register_iot(self, msg_from_iot: dict) -> dict:

        dev_id = msg_from_iot["ID"]
        id_int = self._id_to_128(dev_id)

        pd1_c1 = msg_from_iot["PD1_C1"]
        pf_cf0 = msg_from_iot["PF_CF0"]
        pf_cf1 = msg_from_iot["PF_CF1"]

        Tj = self._mask128(self.K ^ pf_cf0 ^ pf_cf1)

        K_minus_1 = self._rand128()
        K0 = self._rand128()

        # Store CA-side state
        self.devices[dev_id] = {
            "Kp_minus_1": K_minus_1,
            "Kp": K0,
            "Kc": pd1_c1,
            "D_CA_G": 0,
            "ID_int": id_int, 
        }

        return {"Tj": Tj, "K0": K0}

    @staticmethod
    def _int128_to_bytes(x: int) -> bytes:
        return CA._mask128(x).to_bytes(16, byteorder="big", signed=False)

    @classmethod
    def H(cls, *vals_128: int) -> int:
        """
        H(v1 || v2 || ... || vn) -> 128-bit output (SHA-256 truncated)
        """
        data = b"".join(cls._int128_to_bytes(v) for v in vals_128)
        digest = hashlib.sha256(data).digest()
        return int.from_bytes(digest[:16], "big")

    # -------- gateway registration (Fig. 3) -------- #
    def register_gateway(self, msg_from_gateway: dict) -> dict:

        IDg = msg_from_gateway["IDg"]

        MK_CA_G = self._rand128()
        K0 = self._rand128()
        r0 = self._rand128()

        # Store CA-side gateway state
        if not hasattr(self, "gateways"):
            self.gateways = {}

        self.gateways[IDg] = {
            "MK_CA_G": MK_CA_G,
            "Kp_CA_G": K0,
            "rp_1": r0,
            "K_CA_G": self.H(K0, r0),
        }

        return {"MK_CA_G": MK_CA_G, "K0": K0, "r0": r0}
    
    def process_gateway_msg_E1(self, msg: dict) -> dict:
        IDg = msg["IDg"]
        Ng = msg["Ng"]
        sigma1 = msg["sigma1"]
        sigma2 = msg["sigma2"]
        E1 = msg["E1"]

        if not hasattr(self, "gateways") or IDg not in self.gateways:
            raise RuntimeError(f"Unknown gateway IDg={IDg}. Register gateway first.")

        gw = self.gateways[IDg]
        IDg_128 = self._id_to_128(IDg)

        # ---- Verify σ1 ----
        exp_sigma1 = self.H(gw["MK_CA_G"], IDg_128, Ng)
        if exp_sigma1 != sigma1:
            raise RuntimeError("σ1 verification failed.")

        # ---- Verify σ2 and set D_CA-G ----
        exp_sigma2_kp = self.H(gw["Kp_CA_G"], IDg_128, Ng)
        exp_sigma2_k  = self.H(gw["K_CA_G"],  IDg_128, Ng)

        if sigma2 == exp_sigma2_kp:
            D_CA_G = -1
        elif sigma2 == exp_sigma2_k:
            D_CA_G = 0
        else:
            raise RuntimeError("σ2 verification failed (neither Kp_CA_G nor K_CA_G matched).")

        # Persist D_CA-G (CA-side)
        gw["D_CA_G"] = D_CA_G

        # ---- Decrypt E1 under K_CA-G ----
        # E1 packs: ID* || r2* || r3* || r1 || Ki*  (each 16 bytes)
        plain = self.decrypt_under_k(gw["K_CA_G"], E1)
        if len(plain) != 16 * 5:
            raise RuntimeError("E1 length unexpected.")

        def b2i(chunk: bytes) -> int:
            return int.from_bytes(chunk, "big")

        ID_star = b2i(plain[0:16])
        r2_star = b2i(plain[16:32])
        r3_star = b2i(plain[32:48])
        r1      = b2i(plain[48:64])
        Ki_star = b2i(plain[64:80])

        # ---- Recover r2' and ID' ----
        r2_prime = self._mask128(r2_star ^ self.K)
        ID_prime = self._mask128(ID_star ^ self.H(r1, r2_prime))

        gw["last_ID_prime"] = ID_prime

        # ---- Build σ3 ----
        sigma3 = self.H(gw["MK_CA_G"], self.ID_CA, self._mask128(D_CA_G), self._mask128(Ng + 1))

        matched = None
        matched_dev_id = None
        for dev_id, rec in self.devices.items():
            if rec.get("ID_int") == ID_prime:
                matched = rec
                matched_dev_id = dev_id
                break

        if matched is None:
            raise RuntimeError("Unable to map ID' to a registered IoT device.")

        Kp_minus_1 = matched["Kp_minus_1"]
        Kp         = matched["Kp"]
        Kc         = matched["Kc"]
        rp_1       = gw["rp_1"]

        # ---- Build E2 = {Kp-1, Kp, Kc, r^p_1}_{K_CA-G} ----
        E2_plain = (
            self._int128_to_bytes(Kp_minus_1) +
            self._int128_to_bytes(Kp) +
            self._int128_to_bytes(Kc) +
            self._int128_to_bytes(rp_1)
        )
        E2 = self.encrypt_under_k(gw["K_CA_G"], E2_plain)

        # (Optional) keep which device matched for debugging
        gw["matched_dev_id"] = matched_dev_id


        return {
            "sigma3": sigma3,
            "E2": E2,
            "D_CA_G": D_CA_G,
            # Optional debug:
            # "_debug": {"ID_prime": ID_prime, "r2_prime": r2_prime}
        }
