# iot_device.py
import secrets
import hashlib

class IoTDevice:
    def __init__(self, device_id: str):
        self.ID = device_id

        # Represent ID as 128-bit int (needed for XOR in ID*)
        self.ID_int = self._id_to_128(device_id)

        # Stored after registration
        self.Tj = None
        self.C1 = None
        self.Kp = None

        # Keep PF(CF0), PF(CF1) received from CA during registration
        self.PF_CF0 = None
        self.PF_CF1 = None

        # Session state for PD^i(Ci)
        self.session_i = 1
        self.Ci = None

    @staticmethod
    def _rand128() -> int:
        return secrets.randbits(128)

    @staticmethod
    def _mask128(x: int) -> int:
        return x & ((1 << 128) - 1)

    @staticmethod
    def _int128_to_bytes(x: int) -> bytes:
        return IoTDevice._mask128(x).to_bytes(16, byteorder="big", signed=False)

    @staticmethod
    def _id_to_128(s: str) -> int:
        digest = hashlib.sha256(s.encode("utf-8")).digest()
        return int.from_bytes(digest[:16], "big")

    @classmethod
    def H(cls, *vals_128: int) -> int:
        data = b"".join(cls._int128_to_bytes(v) for v in vals_128)
        digest = hashlib.sha256(data).digest()
        return int.from_bytes(digest[:16], "big")
    
    @staticmethod
    def _puf(x: int) -> int:
        # Same simplified puf definition as CA
        return IoTDevice._mask128(x + 1)

    @classmethod
    def PF(cls, challenge: int) -> int:
        # PF(CF) = puf(CF + 1)
        return cls._puf(cls._mask128(challenge + 1))

    @classmethod
    def PD1(cls, challenge: int) -> int:
        # PD^1(C) = puf(C + 1) (simplified)
        return cls._puf(cls._mask128(challenge + 1))

    # -------- protocol steps (Fig registration) -------- #
    def receive_pf_from_ca(self, msg_from_ca: dict) -> None:
        """
        CA sends PF(CF0), PF(CF1). We store them.
        """
        self.PF_CF0 = msg_from_ca["PF_CF0"]
        self.PF_CF1 = msg_from_ca["PF_CF1"]

    def build_registration_message(self) -> dict:

        self.C1 = self._rand128()
        msg = {
            "ID": self.ID,
            "PD1_C1": self.PD1(self.C1),
            "PF_CF0": self.PF_CF0,
            "PF_CF1": self.PF_CF1,
        }
        return msg


    @classmethod
    def PDi(cls, challenge: int) -> int:
        # PD^i(Ci) — simplified same function for now
        return cls._puf(cls._mask128(challenge + 1))

    # -------- existing registration finalize (update it slightly) -------- #
    def finalize_registration(self, msg_from_ca: dict) -> None:
        self.Tj = msg_from_ca["Tj"]
        self.Kp = msg_from_ca["K0"]

        # Start Ci chain at C1 after registration
        if self.C1 is None:
            raise RuntimeError("C1 not set; call build_registration_message() first.")
        self.Ci = self.C1

    def build_first_auth_message(self, r1: int) -> dict:
        """
        Implements the IoT-side computations in your screenshot and returns:
          M1 || ID* || r2* || Ki* || r3*
        """
        if None in (self.Tj, self.Kp, self.Ci, self.PF_CF0, self.PF_CF1):
            raise RuntimeError("Device not fully initialized (registration incomplete).")

        # r2, r3 random 128-bit
        r2 = self._rand128()
        r3 = self._rand128()

        # ID* = H(r1, r2) XOR ID
        ID_star = self._mask128(self.H(r1, r2) ^ self.ID_int)

        # Ki = PD^i(Ci)
        Ki = self._mask128(self.PDi(self.Ci))

        # Ki* = Kp XOR Ki
        Ki_star = self._mask128(self.Kp ^ Ki)

        # M1 = H(Ki, r1, r3)
        M1 = self.H(Ki, r1, r3)

        # r2* = PF(CF0) XOR r2
        r2_star = self._mask128(self.PF_CF0 ^ r2)

        # delete r2 and PF(CF0) (we’ll drop references)
        r2 = None
        self.PF_CF0 = None

        # r2* = r2* XOR PF(CF1) XOR Tj
        r2_star = self._mask128(r2_star ^ self.PF_CF1 ^ self.Tj)

        # delete PF(CF1)
        self.PF_CF1 = None

        # r3* = r3 XOR Ki
        r3_star = self._mask128(r3 ^ Ki)

        # (Optional) mimic "delete r3" locally
        r3 = None

        msg = {
            "M1": M1,
            "ID_star": ID_star,
            "r2_star": r2_star,
            "Ki_star": Ki_star,
            "r3_star": r3_star,
            # Useful for debugging (remove later):
            # "_debug": {"Ki": Ki},
        }
        return msg
    
    def _update_Ci(self):
        # Ci = H(Ci)
        self.Ci = self.H(self.Ci)

    def process_msg2_and_build_Khat(self, D_IG: int, M2: int, r1: int, r3_star: int) -> dict:

        # ---- If D_IG == -1, update Ci ----
        if D_IG == -1:
            self._update_Ci()
            self.session_i += 1   # logical PD state increment

        # ---- Recompute Ki = PD^i(Ci) ----
        Ki = self._mask128(self.PDi(self.Ci))

        # ---- Recover r3 = r3* ⊕ Ki ----
        r3 = self._mask128(r3_star ^ Ki)

        # ---- Compute Ki+1 = PD^{i+1}(H(Ci)) ----
        Ci_next = self.H(self.Ci)
        Ki_plus_1 = self._mask128(self.PDi(Ci_next))

        # ---- K̂_{i+1} = Ki+1 ⊕ Ki ----
        Khat_i_plus_1 = self._mask128(Ki_plus_1 ^ Ki)

        # ---- Session key ----
        Ks = self.H(r1, r3, Ki)

        # ---- Persist updates ----
        self.Ci = Ci_next
        self.session_i += 1

        return {
            "Khat_i_plus_1": Khat_i_plus_1,
            "Ks": Ks
        }
