# gateway.py
import secrets
import hashlib

class Gateway:
    def __init__(self, gateway_id: str):
        self.IDg = gateway_id

        # Stored after registration
        self.MK_CA_G = None       
        self.Kp_CA_G = None       
        self.rp_1 = None          
        self.K_CA_G = None       
        self.D_IG = 0   

    @staticmethod
    def _rand128() -> int:
        return secrets.randbits(128)

    @staticmethod
    def _mask128(x: int) -> int:
        return x & ((1 << 128) - 1)

    @staticmethod
    def _int128_to_bytes(x: int) -> bytes:
        return Gateway._mask128(x).to_bytes(16, byteorder="big", signed=False)

    @classmethod
    def H(cls, *vals_128: int) -> int:
        """
        H(v1 || v2 || ... || vn) → 128-bit output
        """
        data = b"".join(cls._int128_to_bytes(v) for v in vals_128)
        digest = hashlib.sha256(data).digest()
        return int.from_bytes(digest[:16], "big")

    # -------- protocol steps (Fig. 3) -------- #
    def build_registration_request(self) -> dict:
        # G_l -> CA : IDg
        return {"IDg": self.IDg}

    def finalize_registration(self, msg_from_ca: dict) -> None:

        self.MK_CA_G = msg_from_ca["MK_CA_G"]
        self.Kp_CA_G = msg_from_ca["K0"]
        self.rp_1 = msg_from_ca["r0"]
        self.K_CA_G = self.H(self.Kp_CA_G, self.rp_1)
        self.D_IG = 0

    def receive_hello_and_send_r1(self) -> int:
        self.r1 = self._rand128()
        return self.r1

    # -------- Fig. 4: receive first bundle -------- #
    def receive_first_auth_bundle(self, msg: dict) -> None:

        if self.r1 is None:
            raise RuntimeError("Handshake not started: r1 not set.")

        required = {"M1", "ID_star", "r2_star", "Ki_star", "r3_star"}
        missing = required - set(msg.keys())
        if missing:
            raise ValueError(f"Missing fields from IoT: {missing}")

        self.last_msg_from_iot = msg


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
    def encrypt_under_k(cls, key_128: int, plaintext: bytes) -> bytes:
        ks = cls._keystream(key_128, len(plaintext))
        return cls._xor_bytes(plaintext, ks)

    @staticmethod
    def _hamming_distance_128(a: int, b: int) -> int:
        # number of differing bits in 128-bit values
        return (a ^ b).bit_count()
    
    @classmethod
    def decrypt_under_k(cls, key_128: int, ciphertext: bytes) -> bytes:
        # XOR stream cipher: decrypt is identical to encrypt
        ks = cls._keystream(key_128, len(ciphertext))
        return cls._xor_bytes(ciphertext, ks)


    @staticmethod
    def _to_signed_dig(d: int) -> int:
        # D_IG and D_CA-G can be -1 or 0. We'll keep as int.
        return int(d)

    @classmethod
    def _pack_E2_fields(cls, Kp_minus_1: int, Kp: int, Kc: int, rp_1: int) -> bytes:
        return (
            cls._int128_to_bytes(Kp_minus_1) +
            cls._int128_to_bytes(Kp) +
            cls._int128_to_bytes(Kc) +
            cls._int128_to_bytes(rp_1)
        )

    @staticmethod
    def _id_ca_128() -> int:
        # matches CA._id_to_128("CA") logic
        digest = hashlib.sha256(b"CA").digest()
        return int.from_bytes(digest[:16], "big")


    def build_msg_to_ca(self) -> dict:
         
        if None in (self.MK_CA_G, self.K_CA_G, self.r1, self.last_msg_from_iot):
            raise RuntimeError("Missing state (gateway registration or IoT bundle/r1 not set).")

        Ng = self._rand128()
        self.Ng = Ng 
        IDg_128 = self._id_to_128(self.IDg)

        sigma1 = self.H(self.MK_CA_G, IDg_128, Ng)
        sigma2 = self.H(self.K_CA_G,  IDg_128, Ng)

        # Pack: ID* || r2* || r3* || r1 || Ki*
        m = self.last_msg_from_iot
        plaintext = (
            self._int128_to_bytes(m["ID_star"]) +
            self._int128_to_bytes(m["r2_star"]) +
            self._int128_to_bytes(m["r3_star"]) +
            self._int128_to_bytes(self.r1) +
            self._int128_to_bytes(m["Ki_star"])
        )

        E1 = self.encrypt_under_k(self.K_CA_G, plaintext)

        return {
            "IDg": self.IDg,
            "Ng": Ng,
            "sigma1": sigma1,
            "sigma2": sigma2,
            "E1": E1,
        }
    
    def process_ca_reply_and_build_msg2(self, ca_reply: dict, tau: int = 0) -> dict:

        if None in (self.MK_CA_G, self.K_CA_G, self.r1, getattr(self, "Ng", None), self.last_msg_from_iot):
            raise RuntimeError("Missing state: run gateway registration + IoT bundle + build_msg_to_ca() first.")

        sigma3 = ca_reply["sigma3"]
        E2 = ca_reply["E2"]
        D_CA_G = ca_reply["D_CA_G"]

        # ---- If D_CA-G == -1, update K_CA-G = H(K_CA-G || r1^p) ----
        # We need r1^p (rp_1) which we already store from gateway registration.
        if D_CA_G == -1:
            self.K_CA_G = self.H(self.K_CA_G, self.rp_1)

        # ---- Verify σ3 ----
        ID_CA = self._id_ca_128()
        exp_sigma3 = self.H(self.MK_CA_G, ID_CA, self._mask128(D_CA_G), self._mask128(self.Ng + 1))
        if exp_sigma3 != sigma3:
            raise RuntimeError("σ3 verification failed.")

        # ---- Decrypt E2 under current K_CA-G ----
        plain = self.decrypt_under_k(self.K_CA_G, E2)
        if len(plain) != 16 * 4:
            raise RuntimeError("E2 length unexpected.")

        def b2i(chunk: bytes) -> int:
            return int.from_bytes(chunk, "big")

        Kp_minus_1 = b2i(plain[0:16])
        Kp         = b2i(plain[16:32])
        Kc         = b2i(plain[32:48])
        rp_1_new   = b2i(plain[48:64])

        # Update stored r^p_1 from CA (if protocol expects sync)
        self.rp_1 = rp_1_new

        # ---- Use stored IoT first bundle ----
        m = self.last_msg_from_iot
        M1      = m["M1"]
        r3_star = m["r3_star"]
        Ki_star = m["Ki_star"]

        # ---- Branch 1: FHD(Ki* ⊕ Kp, Kc) <= τ ----
        left1 = self._mask128(Ki_star ^ Kp)
        if self._hamming_distance_128(left1, Kc) <= tau:
            D_IG = 0
            Ka = Kc
            r3 = self._mask128(r3_star ^ Kc)

            exp_M1 = self.H(Kc, self.r1, r3)
            if exp_M1 != M1:
                raise RuntimeError("M1 check failed (branch D_IG=0).")

        else:
            # ---- Branch 2: FHD(Ki* ⊕ Kp-1, Kp) <= τ ----
            left2 = self._mask128(Ki_star ^ Kp_minus_1)
            if self._hamming_distance_128(left2, Kp) <= tau:
                D_IG = -1
                Ka = Kp
                r3 = self._mask128(r3_star ^ Kp)

                exp_M1 = self.H(Kp, self.r1, r3)
                if exp_M1 != M1:
                    raise RuntimeError("M1 check failed (branch D_IG=-1).")
            else:
                raise RuntimeError("FHD checks failed: cannot authenticate IoT.")

        # ---- Compute M2 ----
        M2 = self.H(Ka, self._mask128(D_IG), self.r1, r3)

        # Persist D_IG
        self.D_IG = D_IG

        return {"D_IG": D_IG, "M2": M2}

