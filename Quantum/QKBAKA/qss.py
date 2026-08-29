import hashlib
import secrets
from typing import Dict, Any
import time


class QSS:
    def __init__(self):
        # identity verifier database for TSP registration
        self.tsp_identity_db = {}

        # simulate SMC pool / generated quantum prefilled keys
        self.pfk_registry = {}
        self.tbox_registry = {}
        self.delta_t = 60
        self.current_auth_session = {}

    # ---------------------------
    # Helper functions
    # ---------------------------

    def _hash_h1(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha256(joined.encode()).hexdigest()
    
    def _encrypt_with_pfk(self, plaintext_hex: str, pfk_hex: str) -> str:
        return self._xor_hex_strings(plaintext_hex, pfk_hex)

    def _generate_pfk(self, nbytes: int = 32) -> str:
        """
        Simulated QRNG-backed PFK generation using secure randomness.
        """
        return secrets.token_hex(nbytes)

    def _xor_hex_strings(self, hex1: str, hex2: str) -> str:
        x = int(hex1, 16) ^ int(hex2, 16)
        width = max(len(hex1), len(hex2))
        return f"{x:0{width}x}"

    # ---------------------------
    # TSP registration - Step R2
    # ---------------------------

    def process_tsp_registration_r1(self, registration_message: Dict[str, Any]) -> Dict[str, Any]:
        """
        Step R2:
        - receive {h1(TID)}
        - check if already exists
        - if not, generate PFK_T
        - compute NID = h1(h(TID) || PFK_T)
        - store NID
        - return {NID XOR PFK_T}
        """
        h1_tid = registration_message["h1_tid"]

        if h1_tid in self.tsp_identity_db:
            return {
                "status": "rejected",
                "reason": "tsp_already_registered"
            }

        pfk_t = self._generate_pfk()
        nid = self._hash_h1(h1_tid, pfk_t)

        self.tsp_identity_db[h1_tid] = {
            "NID": nid,
            "PFK_T": pfk_t
        }
        self.pfk_registry[h1_tid] = pfk_t

        mR2 = self._xor_hex_strings(nid, pfk_t)

        return {
            "status": "ok",
            "mR2": mR2
        }

    def debug_print_tsp_registry(self) -> None:
        print("=== QSS TSP Registry ===")
        for h1_tid, record in self.tsp_identity_db.items():
            print(f"h1(TID) = {h1_tid}")
            print(f"NID = {record['NID']}")
            print(f"PFK_T = {record['PFK_T']}")
            print("---")
    
    def debug_print_tbox_registry(self) -> None:
        print("=== QSS TBOX Registry ===")
        for h1_sn_vin, record in self.tbox_registry.items():
            print(f"h1(SN||VIN) = {h1_sn_vin}")
            print(f"VID = {record['VID']}")
            print(f"PFK_V = {record['PFK_V']}")
            print("---")

    def process_tbox_registration_r4(self, registration_message: Dict[str, Any]) -> Dict[str, Any]:
        """
        TBOX registration - Step R2:
        - receive {h1(SN||VIN)}
        - check whether it already exists
        - if not, generate VID
        - extract/generate PFK_V
        - store VID in registry
        - return mR5 = {VID XOR PFK_V}
        """
        h1_sn_vin = registration_message["h1_sn_vin"]

        if h1_sn_vin in self.tbox_registry:
            return {
                "status": "rejected",
                "reason": "tbox_already_registered"
            }

        pfk_v = self._generate_pfk()
        vid = self._hash_h1("VID", h1_sn_vin, pfk_v)

        self.tbox_registry[h1_sn_vin] = {
            "VID": vid,
            "PFK_V": pfk_v
        }

        mR5 = self._xor_hex_strings(vid, pfk_v)

        return {
            "status": "ok",
            "mR5": mR5
        }
    
    def debug_print_authentication_a2(self) -> None:
        print("=== QSS Authentication Step A2 ===")
        print(f"VID* = {self.current_auth_session.get('VID_star')}")
        print(f"PFK_V = {self.current_auth_session.get('PFK_V')}")
        print(f"PFK_Vi = {self.current_auth_session.get('PFK_Vi')}")
        print(f"KEK_i = {self.current_auth_session.get('KEK_i')}")
        print(f"KKEK_Vi = {self.current_auth_session.get('KKEK_Vi')}")
        print(f"R_i = {self.current_auth_session.get('R_i')}")
        print(f"tSi = {self.current_auth_session.get('tSi')}")
        print(f"tRi = {self.current_auth_session.get('tRi')}")
        
    def process_authentication_a2(self, auth_request: Dict[str, Any]) -> Dict[str, Any]:

        if auth_request.get("status") != "ok":
            return {
                "status": "error",
                "reason": "invalid_auth_request_wrapper"
            }

        mA1 = auth_request["mA1"]
        qi = mA1["Qi"]
        received_auth_hash = mA1["auth_hash"]
        t_si = mA1["tSi"]

        t_ri = int(time.time())
        if (t_ri - t_si) >= self.delta_t:
            return {
                "status": "error",
                "reason": "timestamp_invalid"
            }

        matched_h1_sn_vin = None
        matched_vid = None
        matched_pfk_v = None

        for h1_sn_vin, record in self.tbox_registry.items():
            pfk_v = record["PFK_V"]
            vid_star = self._xor_hex_strings(qi, self._hash_h1(pfk_v))
            expected_hash = self._hash_h1(qi, t_si)

            if expected_hash == received_auth_hash and vid_star == record["VID"]:
                matched_h1_sn_vin = h1_sn_vin
                matched_vid = vid_star
                matched_pfk_v = pfk_v
                break

        if matched_vid is None:
            return {
                "status": "error",
                "reason": "integrity_or_identity_verification_failed"
            }

        pfk_vi = self._generate_pfk()
        kek_i = self._generate_pfk()
        encrypted_kek = self._encrypt_with_pfk(kek_i, pfk_vi)
        kkek_vi = self._xor_hex_strings(matched_vid, encrypted_kek)
        r_i = self._hash_h1(kkek_vi, pfk_vi, t_si)

        self.current_auth_session = {
            "h1_sn_vin": matched_h1_sn_vin,
            "VID_star": matched_vid,
            "PFK_V": matched_pfk_v,
            "PFK_Vi": pfk_vi,
            "KEK_i": kek_i,
            "KKEK_Vi": kkek_vi,
            "R_i": r_i,
            "tSi": t_si,
            "tRi": t_ri,
        }

        return {
            "status": "ok",
            "mA2": {
                "KKEK_Vi": kkek_vi,
                "R_i": r_i,
                "tSi": t_si,
            }
        }
    
    def debug_print_authentication_a4(self) -> None:
        print("=== QSS Authentication Step A4 ===")
        print(f"KEK_i = {self.current_auth_session.get('KEK_i')}")
        print(f"W_i = {self.current_auth_session.get('W_i')}")
        print(f"TSP_h1_tid = {self.current_auth_session.get('TSP_h1_tid')}")
        print(f"NID = {self.current_auth_session.get('NID')}")
        print(f"PFK_Ti = {self.current_auth_session.get('PFK_Ti')}")
        print(f"S_i = {self.current_auth_session.get('S_i')}")
        print(f"KKEK_Ti = {self.current_auth_session.get('KKEK_Ti')}")
        print(f"tSi = {self.current_auth_session.get('tSi')}")
    
    def process_authentication_a4(self, tbox_a3_result: Dict[str, Any]) -> Dict[str, Any]:

        mA3 = tbox_a3_result["mA3"]
        w_i = mA3["W_i"]
        received_w_i_hash = mA3["W_i_hash"]

        kek_i = self.current_auth_session["KEK_i"]
        h1_sn_vin = self.current_auth_session["h1_sn_vin"]

        expected_w_i = self._xor_hex_strings(h1_sn_vin, kek_i)
        expected_w_i_hash = self._hash_h1(expected_w_i, kek_i)

        if expected_w_i != w_i or expected_w_i_hash != received_w_i_hash:
            return {
                "status": "error",
                "reason": "protection_key_distribution_failed"
            }

        # single-TSP simulation: use the first registered TSP
        tsp_h1_tid, tsp_record = next(iter(self.tsp_identity_db.items()))
        nid = tsp_record["NID"]

        pfk_ti = self._generate_pfk()
        s_i = self._xor_hex_strings(self._hash_h1(pfk_ti), nid)
        encrypted_kek = self._encrypt_with_pfk(kek_i, pfk_ti)
        kkek_ti = self._xor_hex_strings(nid, encrypted_kek)

        self.current_auth_session.update({
            "W_i": w_i,
            "PFK_Ti": pfk_ti,
            "TSP_h1_tid": tsp_h1_tid,
            "NID": nid,
            "S_i": s_i,
            "KKEK_Ti": kkek_ti,
        })

        return {
            "status": "ok",
            "mA4": {
                "KKEK_Ti": kkek_ti,
                "S_i": s_i,
                "W_i": w_i,
                "tSi": self.current_auth_session["tSi"],
            }
        }