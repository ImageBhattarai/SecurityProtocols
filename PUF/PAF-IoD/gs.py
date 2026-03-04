# gs.py
import secrets
import hashlib
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM



class GS:
    def __init__(self) -> None:
        self.ID_GS = ""
        self.K_GS = ""
        self.GID_GS = ""

    def enroll(self, id_gs: str = "") -> None:
        # 1) ID_GS
        self.ID_GS = id_gs if id_gs else secrets.token_hex(16)

        # 2) K_GS
        self.K_GS = secrets.token_hex(32)

        # 3) GID_GS = H(ID_GS || K_GS)
        h = hashlib.sha256()
        h.update(self.ID_GS.encode())
        h.update(self.K_GS.encode())
        self.GID_GS = h.hexdigest()


    def register(self, id_gs: str = ""):
        self.enroll(id_gs)
        return self.ID_GS, self.K_GS, self.GID_GS
    

    def enroll_drone(self, msg: dict):
        beta = msg["beta"]
        ch_d = msg["challenge"]
        sid  = msg["sid"]

        # K_g = H(GID_GS || K_GS || ID_GS)
        h = hashlib.sha256()
        h.update(self.GID_GS.encode())
        h.update(self.K_GS.encode())
        h.update(self.ID_GS.encode())
        K_g_full = h.digest()
        K_g = K_g_full[:16]

        IV_g = bytes(~b & 0xFF for b in K_g)
        AD_g = K_g

        aesgcm = AESGCM(K_g)
        plaintext = f"{beta}:{ch_d}:{sid}".encode()
        ciphertext = aesgcm.encrypt(IV_g, plaintext, AD_g)

        if not hasattr(self, "drone_db"):
            self.drone_db = {}

        self.drone_db[sid] = {
            "ciphertext": ciphertext,
            "iv": IV_g,
            "ad": AD_g,
            "Kg": K_g,
            "beta": beta,   # <- NEW: needed later for GS→Drone AEAD
        }


    def user_enroll_step2(self, msg_from_user: dict):
    
        id_u = msg_from_user["id_u"]
        Q1 = msg_from_user["Q1"]

        # ---- select RA_r ----
        RA_r = secrets.token_bytes(16)

        # ---- compute E1 = (ID_U ⊕ Q1 ⊕ RA_r) ----
        # convert ID_U + Q1 into bytes and hash to equalize sizes
        h = hashlib.sha256()
        h.update(id_u.encode())
        h.update(Q1)
        tmp = h.digest()
        E1 = bytes([tmp[i] ^ RA_r[i] for i in range(16)])

        # ---- compute K_g = H(GID_GS || K_GS || ID_GS) ----
        h2 = hashlib.sha256()
        h2.update(self.GID_GS.encode())
        h2.update(self.K_GS.encode())
        h2.update(self.ID_GS.encode())
        K_g_full = h2.digest()
        K_g = K_g_full[:16]  # 128-bit 

        # ---- IV_g and AD_g ----
        IV_g = bytes(~b & 0xFF for b in K_g)
        AD_g = K_g

        # ---- AEAD encrypt (E1, RA_r) ----
        plaintext = E1 + RA_r
        aesgcm = AESGCM(K_g)
        Qr = aesgcm.encrypt(IV_g, plaintext, AD_g)

        # ---- assign SID_k list from drone DB ----
        # paper says (k = 1..N)
        SID_k = list(self.drone_db.keys()) if hasattr(self, "drone_db") else []

        # ---- compose message to SD_i ----
        return {
            "Qr": Qr,
            "MC_r": None,  # MC_r implicit in GCM tag (we can extract later if needed)
            "SID_k": SID_k,
            "GID_GS": self.GID_GS,
            "IV_g": IV_g,
            "AD_g": AD_g,
            "K_g": K_g,
        }
    

    def verify_MG1_and_generate_MG2(self, MG1: dict):

        T1   = MG1["T1"]
        SID  = MG1["SID"]
        MC_r = MG1["MC_r"]

        # 1) Timestamp freshness check: |T_now - T1| <= 60 seconds
        T_now = int(time.time())
        if abs(T_now - T1) > 60:
            raise ValueError("MG1 rejected: timestamp outside 60s window")

        # 2) Check SID is known to GS
        if not hasattr(self, "drone_db") or SID not in self.drone_db:
            raise ValueError(f"MG1 rejected: unknown SID '{SID}' at GS")

        drone_rec = self.drone_db[SID]

        # 3) Re-derive K_g and IV_g, AD_g (as in ESD-2)
        h = hashlib.sha256()
        h.update(self.GID_GS.encode())
        h.update(self.K_GS.encode())
        h.update(self.ID_GS.encode())
        Kg_full = h.digest()
        Kg = Kg_full[:16]                         # 128-bit AES key

        IV_g = bytes(~b & 0xFF for b in Kg)
        AD_g = Kg

        # ---- MC_r check (MC_r == MC_r*): AEAD decryption must succeed ----
        aesgcm_g = AESGCM(Kg)
        try:
            _ = aesgcm_g.decrypt(IV_g, MC_r, AD_g)
        except Exception:
            # Any failure here = authentication tag mismatch
            raise ValueError("MG1 rejected: MC_r authentication failed")

        # At this point, MG1 is fresh, SID is known, and MC_r is valid.

        # 4) Build GS→Drone message using the enrolled β_k as key material
        beta_str = drone_rec["beta"]
        # Turn β_k into a 128-bit AES key (paper uses β_k directly as key)
        beta_key_full = hashlib.sha256(beta_str.encode()).digest()
        beta_key = beta_key_full[:16]

        # ---- Generate RA2, RA3, T2 (fresh nonces and timestamp) ----
        RA2 = secrets.token_bytes(16)
        RA3 = secrets.token_bytes(16)
        T2  = int(time.time())

        # ---- Derive K2 (session key) from RA2, RA3, β_k, SID ----
        # This *must* match the formula used on the drone side.
        hk = hashlib.sha256()
        hk.update(RA2)
        hk.update(RA3)
        hk.update(beta_key)
        hk.update(SID.encode())
        K2_full = hk.digest()
        K2 = K2_full[:16]

        # Store session material for Algorithm 4
        drone_rec["RA2"] = RA2
        drone_rec["RA3"] = RA3
        drone_rec["K2"]  = K2
        self.drone_db[SID] = drone_rec   # write back

        # ---- Nonce/IV and associated data for this GS→Drone AEAD ----
        IV4 = bytes(~b & 0xFF for b in beta_key)
        AD4 = beta_key

        # Plaintext P3 for drone: RA2 || RA3 || T2
        P3 = RA2 + RA3 + T2.to_bytes(8, "big")

        aesgcm_beta = AESGCM(beta_key)
        CT = aesgcm_beta.encrypt(IV4, P3, AD4)
        # GCM tag is included inside CT; we don't keep a separate MC3 variable.
        MC3 = b""

        MG2 = {
            "CT": CT,
            "SID": SID,
            "T2": T2,
            "RA2": RA2,
            "RA3": RA3,
            "GID_GS": self.GID_GS,
            "IV4": IV4,
            "AD4": AD4,
            "MC3": MC3,
        }

        return MG2

    def verify_MG3(self, MG3: dict):

        CT1 = MG3["CT1"]
        IV6 = MG3["IV6"]
        AD6 = MG3["AD6"]
        SID = MG3["SID"]
        T3  = MG3["T3"]

        # 1) Timestamp freshness (≤ 60 sec)
        T_now = int(time.time())
        if abs(T_now - T3) > 60:
            raise ValueError("MG3 rejected: timestamp expired")

        # 2) Lookup drone in database
        if SID not in self.drone_db:
            raise ValueError("MG3 rejected: unknown SID")

        drone_rec = self.drone_db[SID]

        # 3) Retrieve RA2, RA3, K2 and β_k from stored state
        RA2 = drone_rec["RA2"]
        RA3 = drone_rec["RA3"]
        K2  = drone_rec["K2"]
        beta_str = drone_rec["beta"]

        beta_key_full = hashlib.sha256(beta_str.encode()).digest()
        beta_k = beta_key_full[:16]

        # 4) AEAD decrypt CT1 with K2 (MC4 check)
        aesgcm = AESGCM(K2)
        try:
            P5 = aesgcm.decrypt(IV6, CT1, AD6)
        except Exception:
            raise ValueError("MG3 rejected: MC4 authentication failed")

        # P5 = RA2 || RA3 || RA4 || T3 || SK_v
        pos = 0
        RA2_dec = P5[pos:pos+16]; pos += 16
        RA3_dec = P5[pos:pos+16]; pos += 16
        RA4     = P5[pos:pos+16]; pos += 16
        T3_dec  = int.from_bytes(P5[pos:pos+8], "big"); pos += 8
        SK_v    = P5[pos:]

        # Consistency checks
        if RA2_dec != RA2 or RA3_dec != RA3 or T3_dec != T3:
            raise ValueError("MG3 rejected: decrypted contents mismatch")

        # 5) Compute SK_Dk & SK_v1 (GS side)
        h4 = hashlib.sha256()
        h4.update(RA2)
        h4.update(RA3)
        h4.update(beta_k)
        h4.update(RA4)
        h4.update(T3.to_bytes(8, "big"))
        SK_Dk = h4.digest()

        SK_v1 = hashlib.sha256(SK_Dk).digest()

        # 6) Compare keys (final authentication check)
        if SK_v != SK_v1:
            raise ValueError("MG3 rejected: session key mismatch")

        return {
            "SK_session": SK_v,
            "status": "authentication successful",
        }
    

    def apply_user_update(self, update_msg: dict):
  
        user_id = update_msg["id_u"]

        if not hasattr(self, "user_db"):
            self.user_db = {}

        rec = self.user_db.get(user_id, {})

        rec.update({
            "beta": update_msg["beta_n"],
            "RP":   update_msg["RP_n"],
            "RA1":  update_msg["RA1_n"],
            "CT_r": update_msg["CT_r_n"],
        })

        self.user_db[user_id] = rec
