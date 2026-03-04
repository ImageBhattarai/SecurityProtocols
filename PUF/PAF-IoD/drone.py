import hashlib
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets

class Drone:
    def __init__(self):
        self.ID_D = 0
        self.CH_D = 0
        self.RP = ""
        self.ID_store = []
        self.beta = None  
        self.SID = None 

    def enroll(self, ch_d: int, id_d: int):
        self.ID_D = id_d
        self.CH_D = ch_d

        rsp = ch_d + 1
        h = hashlib.sha256(str(rsp).encode()).hexdigest()
        beta_k = h[:16]
        self.beta = beta_k                  # store β_k
        self.RP = h[16:]

        # you can define SID however you want; this is canonical now:
        sid = hashlib.sha256(
            f"{self.ID_D}{beta_k}".encode()
        ).hexdigest()
        self.SID = sid                      # store SID_Dk

        # send to GS:
        return {
            "id_d": self.ID_D,
            "challenge": self.CH_D,
            "beta": beta_k,
            "sid": sid,
        }
        

    def verify_MG2_and_generate_MG3(self, MG2: dict):
        T2   = MG2["T2"]
        SID  = MG2["SID"]
        CT   = MG2["CT"]
        IV4  = MG2["IV4"]
        AD4  = MG2["AD4"]
        RA2  = MG2["RA2"]
        RA3  = MG2["RA3"]
        GID_GS = MG2["GID_GS"]  # unused but kept for completeness

        # 1) Timestamp check (<= 60s)
        T_now = int(time.time())
        if abs(T_now - T2) > 60:
            raise ValueError("MG2 rejected: timestamp expired")

        # 2) Optional SID sanity check
        if hasattr(self, "SID") and self.SID is not None and SID != self.SID:
            raise ValueError("MG2 rejected: SID does not match enrolled SID")

        # 3) Reconstruct β_k from enrollment (we stored it as self.beta)
        if not hasattr(self, "beta") or self.beta is None:
            raise ValueError("Drone missing beta_k from enrollment")

        if isinstance(self.beta, str):
            beta_k = hashlib.sha256(self.beta.encode()).digest()[:16]
        else:
            beta_k = self.beta

        # 4) AEAD decrypt CT using β_k (MC3 check)
        aesgcm = AESGCM(beta_k)
        try:
            P4 = aesgcm.decrypt(IV4, CT, AD4)
        except Exception:
            raise ValueError("MG2 rejected: MC3 authentication failed")

        # P3 was encoded at GS as: RA2 || RA3 || T2
        ra_len = 16  # length of RA2 / RA3
        RA2_dec = P4[:ra_len]
        RA3_dec = P4[ra_len:2 * ra_len]
        T2_dec  = int.from_bytes(P4[2 * ra_len:2 * ra_len + 8], "big")

        if RA2_dec != RA2 or RA3_dec != RA3 or T2_dec != T2:
            raise ValueError("MG2 rejected: decrypted P4 contents mismatch")

        # 5) Generate RA4 and T3
        RA4 = secrets.token_bytes(16)
        T3  = int(time.time())

        # 6) Derive K2 (must match GS formula)
        # K2 = H(RA2 || RA3 || β_k || SID)
        hk = hashlib.sha256()
        hk.update(RA2)
        hk.update(RA3)
        hk.update(beta_k)
        hk.update(SID.encode())
        K2_full = hk.digest()
        K2 = K2_full[:16]
        self.K2 = K2

        # 7) Derive session keys SK_Dk and SK_v
        h4 = hashlib.sha256()
        h4.update(RA2)
        h4.update(RA3)
        h4.update(beta_k)
        h4.update(RA4)
        h4.update(T3.to_bytes(8, "big"))
        SK_Dk = h4.digest()
        SK_v = hashlib.sha256(SK_Dk).digest()

        # 8) Build P5 and AEAD encrypt under K2
        P5 = RA2 + RA3 + RA4 + T3.to_bytes(8, "big") + SK_v

        IV6 = bytes(~b & 0xFF for b in K2)
        AD6 = K2

        aesgcm2 = AESGCM(K2)
        CT1 = aesgcm2.encrypt(IV6, P5, AD6)

        # Store session keys locally on the drone (optional, for debugging)
        self.SK_Dk = SK_Dk
        self.SK_v  = SK_v
        self.RA4   = RA4
        self.T3    = T3

        # MG3 back to GS (for Algorithm 4)
        MG3 = {
            "CT1": CT1,
            "IV6": IV6,
            "AD6": AD6,
            "SID": SID,
            "T3": T3,
        }
        return MG3

