# user.py
import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets
import time


class User:
    def __init__(self):
        self.ID_U = ""
        self.PW_U = ""
        self.RP = ""      # from Gen(Bio)
        self.RA1 = ""     # random value used in AD1 xor

    def enroll_step1(self, id_u: str, pw_u: str, bio: str):
        self.ID_U = id_u
        self.PW_U = pw_u

        # ---- (β, RP) = Gen(Bio) ----
        h = hashlib.sha256(bio.encode()).hexdigest()
        beta = h[:16]
        self.beta = beta      
        self.RP = h[16:]

        # ---- P_l = {β, ID_U, PW_U} ----
        P_l = f"{beta}:{id_u}:{pw_u}".encode()

        # ---- K1 = H(β || ID_U || PW_U) ----
        h2 = hashlib.sha256()
        h2.update(beta.encode())
        h2.update(id_u.encode())
        h2.update(pw_u.encode())
        K1_full = h2.digest()
        self.K1 = K1_full[:16]          # CHANGED: store on self

        # ---- AD1 = (β XOR RA1) ----
        self.RA1 = secrets.token_bytes(len(beta))  # simulated random RA1
        beta_bytes = beta.encode()
        AD1 = bytes([b ^ self.RA1[i] for i, b in enumerate(beta_bytes)])
        self.AD1 = AD1                 # NEW: keep AD1

        # ---- IV1 = invert bits of K1 ----
        IV1 = bytes(~b & 0xFF for b in self.K1)
        self.IV1 = IV1                 # NEW: keep IV1

        # ---- Encrypt P_l using AEAD ----
        aesgcm = AESGCM(self.K1)
        ciphertext = aesgcm.encrypt(IV1, P_l, AD1)
        self.Q1 = ciphertext           # NEW: original Q1 blob

        # SD_i sends {ID_U, Q1} to GS
        return {
            "id_u": self.ID_U,
            "Q1": ciphertext,
            "IV1": IV1,
            "AD1": AD1,
            "K1": self.K1,
            "RP": self.RP,
        }

    
    def enroll_step3(self, msg_from_gs: dict, target_sid=None):
        Qr      = msg_from_gs["Qr"]
        SID_list = msg_from_gs["SID_k"]
        GID_GS  = msg_from_gs["GID_GS"]

        self.Qr = Qr
        self.GID_GS = GID_GS

        # --- choose SID for this user–drone pair ---
        if target_sid is not None:
            # make sure the requested SID is actually in GS's list
            if target_sid not in SID_list:
                raise ValueError(f"target SID {target_sid} not in GS SID list")
            SID_Dk = target_sid
        else:
            # fallback: first SID in the list (old behaviour)
            SID_Dk = SID_list[0] if SID_list else None

        self.SID = SID_Dk

        # --- simulate Q3 (must match later in Algorithm-1) ---
        h = hashlib.sha256()
        h.update(Qr)
        h.update(self.ID_U.encode())
        Q3_bytes = h.digest()[:16]  # 128 bits

        # --- D1 = (β XOR K1) from ENU-1 ---
        beta_bytes = self.beta.encode()
        D1 = bytes([beta_bytes[i] ^ self.K1[i] for i in range(16)])

        # --- compute D2 = SID ⊕ D1 ⊕ Q3 ---
        SID_bytes = hashlib.sha256(SID_Dk.encode()).digest()[:16]
        D2 = bytes([SID_bytes[i] ^ D1[i] ^ Q3_bytes[i] for i in range(16)])
        self.D2 = D2

        # --- Q2 as encryption key ---
        Q2 = self.K1

        # --- IV2 / AD2 ---
        IV2 = bytes(~b & 0xFF for b in Q2)
        AD2 = Q2
        self.IV2 = IV2
        self.AD2 = AD2

        # --- plaintext P1 = Qr | SID | GID_GS ---
        P1 = Qr + SID_Dk.encode() + GID_GS.encode()

        aesgcm = AESGCM(Q2)
        CT_r = aesgcm.encrypt(IV2, P1, AD2)
        self.CT_r = CT_r

        # paper says store these in SD_i memory
        self.store = {
            "CT_r": CT_r,
            "D2": D2,
            "RP": self.RP,
            "RA1": self.RA1,
            "GID_GS": GID_GS,
            "SID": SID_Dk,
            "IV2": IV2,
            "AD2": AD2,
        }

        return {
            "CT_r": CT_r,
            "D2": D2,
            "SID": SID_Dk,
            "GID_GS": GID_GS,
        }



    def login_generate_MG1(self, bio: str):

        # ---------- Step 2: β* = Rep(Bio, RP) (same Gen logic) ----------
        h = hashlib.sha256(bio.encode()).hexdigest()
        beta_star = h[:16]                       # β*
        beta_star_bytes = beta_star.encode()

        # ---------- Step 3: K1* ----------
        h2 = hashlib.sha256()
        h2.update(beta_star.encode())
        h2.update(self.ID_U.encode())
        h2.update(self.PW_U.encode())
        K1_star_full = h2.digest()
        K1_star = K1_star_full[:16]

        # ---------- Step 4: P_l* ----------
        P_l_star = f"{beta_star}:{self.ID_U}:{self.PW_U}".encode()

        # ---------- Step 5: AD1* = β* XOR RA1 ----------
        AD1_star = bytes([beta_star_bytes[i] ^ self.RA1[i] for i in range(16)])

        # ---------- Step 6: D1* = β* XOR K1* ----------
        D1_star = bytes([beta_star_bytes[i] ^ K1_star[i] for i in range(16)])

        # ---------- Step 7: recompute local ciphertext & verify ----------
        IV1_star = bytes(~b & 0xFF for b in K1_star)
        aesgcm1 = AESGCM(K1_star)
        # MC1 check: try decrypt existing Q1 with new key/AD/IV
        try:
            recovered = aesgcm1.decrypt(IV1_star, self.Q1, AD1_star)
        except Exception:
            # local authentication failed
            raise ValueError("Local authentication failed (MC1 mismatch)")

        # optional consistency check with P_l*
        # if recovered != P_l_star:
        #     raise ValueError("Local plaintext mismatch")

        # ---------- Step 10: recover SID via D2, D1*, Q3* ----------
        # Q3* must be identical to ENU-3's definition
        hq3 = hashlib.sha256()
        hq3.update(self.Qr)
        hq3.update(self.ID_U.encode())
        Q3_star = hq3.digest()[:16]

        # SID_bytes_star = D2 ⊕ D1* ⊕ Q3*
        SID_bytes_star = bytes(
            [self.D2[i] ^ D1_star[i] ^ Q3_star[i] for i in range(16)]
        )
        # expected SID bytes from stored SID
        SID_bytes_expected = hashlib.sha256(self.SID.encode()).digest()[:16]
        if SID_bytes_star != SID_bytes_expected:
            raise ValueError("SID reconstruction mismatch (remote auth failed)")

        # ---------- Step 11–12: decrypt CT_r using Q2* = K1_star ----------
        aesgcm2 = AESGCM(K1_star)
        try:
            plain_P1 = aesgcm2.decrypt(self.IV2, self.CT_r, self.AD2)
        except Exception:
            raise ValueError("GS authentication failed (MC_r1 mismatch)")

        # P1 = Qr | SID | GID_GS   (we only need Qr, GID_GS)
        qlen = len(self.Qr)
        sid_len = len(self.SID.encode())
        Qr_from_P1 = plain_P1[:qlen]
        SID_from_P1 = plain_P1[qlen:qlen + sid_len].decode()
        GID_from_P1 = plain_P1[qlen + sid_len :].decode()

        # sanity checks
        if Qr_from_P1 != self.Qr or SID_from_P1 != self.SID or GID_from_P1 != self.GID_GS:
            raise ValueError("P1 contents mismatch")

        # ---------- Step 13–18: build MG1 ----------
        # split Qr into Qr1, Qr2 (rest implicitly in MC_r)
        q_bytes = self.Qr
        Qr1 = q_bytes[:16]
        Qr2 = q_bytes[16:32]
        MC_r = q_bytes   # carry full blob; GS will use it

        # RA2 and T1
        RA2 = secrets.token_bytes(16)
        T1 = int(time.time())

        # P2 = {RA2, SID ⊕ RA2}
        SID_hash = hashlib.sha256(self.SID.encode()).digest()[:16]
        SID_xor_RA2 = bytes([SID_hash[i] ^ RA2[i] for i in range(16)])
        P2 = RA2 + SID_xor_RA2

        # AD2 = hash(Qr, MC_r, T1, Qr1, Qr2)   (simulates XOR-based formula)
        t_bytes = T1.to_bytes(8, "big")
        had2 = hashlib.sha256()
        had2.update(self.Qr)
        had2.update(MC_r)
        had2.update(t_bytes)
        had2.update(Qr1)
        had2.update(Qr2)
        AD2_login = had2.digest()[:16]

        # K_e = Q1_part ⊕ H(ID_U)
        q1_part = self.Q1[:16]
        id_hash = hashlib.sha256(self.ID_U.encode()).digest()[:16]
        K_e = bytes([q1_part[i] ^ id_hash[i] for i in range(16)])

        # Encrypt P2 under K_e → treat whole ciphertext as Q4, MC2 unused
        aesgcm3 = AESGCM(K_e)
        IV3 = bytes(~b & 0xFF for b in K_e)
        ct_p2 = aesgcm3.encrypt(IV3, P2, AD2_login)

        Q4 = ct_p2
        Q5 = b""      # not used in our simulation
        MC2 = b""     # tag is inside ct_p2; GS will just decrypt

        # store RA2, T1, K_e etc. for later Algorithm 4
        self.RA2 = RA2
        self.T1 = T1
        self.Ke = K_e
        self.AD2_login = AD2_login
        self.IV3 = IV3
        self.Q4 = Q4
        self.Q5 = Q5
        self.MC2 = MC2
        #SID = self.SID_Dk 

        # MG1 as dict
        MG1 = {
            "T1": T1,
            "Qr1": Qr1,
            "Qr2": Qr2,
            "Q4": Q4,
            "Q5": Q5,
            "MC_r": MC_r,
            "MC2": MC2,
            "SID": self.SID,
            "GID_GS": self.GID_GS,
        }
        return MG1
    
    def update_bio_password(self, new_pw: str, new_bio: str):
  
        # --- (βⁿ, RPⁿ) = Gen(Bioⁿ) ---
        h = hashlib.sha256(new_bio.encode()).hexdigest()
        beta_n = h[:16]          # new stable key
        RP_n   = h[16:]          # new helper data

        # store new credentials locally
        self.PW_U = new_pw
        self.RP   = RP_n

        # --- K₁ⁿ = H(βⁿ || ID_U || PW_Uⁿ) ---
        h2 = hashlib.sha256()
        h2.update(beta_n.encode())
        h2.update(self.ID_U.encode())
        h2.update(new_pw.encode())
        K1_n_full = h2.digest()
        K1_n = K1_n_full[:16]    # 128-bit key

        # --- AD₁ⁿ = (βⁿ ⊕ RA₁ⁿ) ---
        RA1_n = secrets.token_bytes(len(beta_n))
        beta_bytes = beta_n.encode()
        AD1_n = bytes(b ^ RA1_n[i] for i, b in enumerate(beta_bytes))

        # --- IV₁ⁿ = invert(K₁ⁿ) bits ---
        IV1_n = bytes(~b & 0xFF for b in K1_n)

        # --- P_lⁿ = {βⁿ, ID_U, PW_Uⁿ} ---
        P_l_n = f"{beta_n}:{self.ID_U}:{new_pw}".encode()

        # --- CTᵣⁿ = E_{K₁ⁿ}((IV₁ⁿ, AD₁ⁿ), P_lⁿ) ---
        aesgcm = AESGCM(K1_n)
        CT_r_n = aesgcm.encrypt(IV1_n, P_l_n, AD1_n)

        # update local RA₁
        self.RA1 = RA1_n

        # return compact update message for GS
        return {
            "id_u": self.ID_U,
            "beta_n": beta_n,
            "RP_n": RP_n,
            "RA1_n": RA1_n,
            "CT_r_n": CT_r_n,
        }