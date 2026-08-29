import hashlib
from typing import Dict, Any
import time
import secrets

class TBOX:
    def __init__(self):
        self.SN = None
        self.VIN = None
        self.h1_sn_vin = None
        self.t_si = None
        self.delta_t = 60
        self.current_auth_state = {}
        self.KEK_i_star = None

        # simulate local SMC contents
        self.smc = {}

        # will be filled in Step R3 later
        self.VID = None
        self.CEK_i = None
        self.KCEK_i = None
        self.CTR_i = 0

    # ---------------------------
    # Helper functions
    # ---------------------------

    def _hash_h1(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha256(joined.encode()).hexdigest()
    
    def preload_pfk_vi_to_smc(self, pfk_vi: str) -> None:
        self.smc["PFK_Vi"] = pfk_vi

    def _decrypt_with_pfk(self, ciphertext_hex: str, pfk_hex: str) -> str:

        return self._xor_hex_strings(ciphertext_hex, pfk_hex)

    def _xor_hex_strings(self, hex1: str, hex2: str) -> str:
        x = int(hex1, 16) ^ int(hex2, 16)
        width = max(len(hex1), len(hex2))
        return f"{x:0{width}x}"

    def preload_pfk_to_smc(self, pfk_v: str) -> None:
        self.smc["PFK_V"] = pfk_v

    def _generate_qr_from_smc(self, nbytes: int = 32) -> str:

        qr = secrets.token_hex(nbytes)
        self.smc["QR"] = qr
        return qr

    def _encrypt_with_kek(self, plaintext_hex: str, kek_hex: str) -> str:

        return self._xor_hex_strings(plaintext_hex, kek_hex)

    def _current_ctr_hex(self, width: int = 64) -> str:
        return f"{self.CTR_i:0{width}x}"

    # ---------------------------
    # TBOX registration - Step R1
    # ---------------------------

    def create_registration_request_r4(self, sn: str, vin: str) -> Dict[str, Any]:
        """
        Step R1:
        - extract SN and VIN
        - compute h1(SN || VIN)
        - send mR4 = {h1(SN || VIN)} to QSS
        """
        self.SN = sn
        self.VIN = vin
        self.h1_sn_vin = self._hash_h1(self.SN, self.VIN)

        return {
            "h1_sn_vin": self.h1_sn_vin
        }

    
    def process_registration_response_r5(self, qss_response: Dict[str, Any]) -> Dict[str, Any]:

        if qss_response.get("status") != "ok":
            return {
                "status": "error",
                "reason": "registration_rejected"
            }

        if "PFK_V" not in self.smc:
            return {
                "status": "error",
                "reason": "missing_pfk_in_smc"
            }

        vid_xor_pfk_v = qss_response["mR5"]
        pfk_v_star = self.smc["PFK_V"]

        self.VID = self._xor_hex_strings(vid_xor_pfk_v, pfk_v_star)

        return {
            "status": "ok",
            "VID": self.VID
        }
    
    def create_authentication_request_a1(self) -> Dict[str, Any]:
        """
        Step A1:
        - generate timestamp tSi
        - compute Qi = h(PFK_V) XOR VID
        - send mA1 = {Qi, h(Qi || tSi), tSi} to QSS
        """
        if self.VID is None:
            return {
                "status": "error",
                "reason": "missing_vid"
            }

        if "PFK_V" not in self.smc:
            return {
                "status": "error",
                "reason": "missing_pfk_in_smc"
            }

        self.t_si = int(time.time())
        pfk_v = self.smc["PFK_V"]

        h_pfk_v = self._hash_h1(pfk_v)
        qi = self._xor_hex_strings(h_pfk_v, self.VID)
        auth_hash = self._hash_h1(qi, self.t_si)

        return {
            "status": "ok",
            "mA1": {
                "Qi": qi,
                "auth_hash": auth_hash,
                "tSi": self.t_si
            }
        }
    
    def debug_print_authentication_a3(self) -> None:
        print("=== TBOX Authentication Step A3 ===")
        print(f"tSi = {self.current_auth_state.get('tSi')}")
        print(f"tRi = {self.current_auth_state.get('tRi')}")
        print(f"KKEK_Vi = {self.current_auth_state.get('KKEK_Vi')}")
        print(f"PFK_Vi = {self.current_auth_state.get('PFK_Vi')}")
        print(f"KEK_i* = {self.current_auth_state.get('KEK_i_star')}")
        print(f"W_i = {self.current_auth_state.get('W_i')}")
        print(f"h(W_i||KEK_i*) = {self.current_auth_state.get('W_i_hash')}")
    
    def process_authentication_response_a3(self, qss_auth_response: Dict[str, Any]) -> Dict[str, Any]:

        mA2 = qss_auth_response["mA2"]
        kkek_vi = mA2["KKEK_Vi"]
        r_i = mA2["R_i"]
        t_si = mA2["tSi"]

        t_ri = int(time.time())
        if (t_ri - t_si) >= self.delta_t:
            return {
                "status": "error",
                "reason": "timestamp_invalid"
            }

        pfk_vi = self.smc["PFK_Vi"]
        expected_r_i = self._hash_h1(kkek_vi, pfk_vi, t_si)
        if expected_r_i != r_i:
            return {
                "status": "error",
                "reason": "integrity_verification_failed"
            }

        encrypted_kek = self._xor_hex_strings(kkek_vi, self.VID)
        self.KEK_i_star = self._decrypt_with_pfk(encrypted_kek, pfk_vi)

        h_sn_vin = self._hash_h1(self.SN, self.VIN)
        wi = self._xor_hex_strings(h_sn_vin, self.KEK_i_star)
        wi_hash = self._hash_h1(wi, self.KEK_i_star)

        self.current_auth_state = {
            "tSi": t_si,
            "tRi": t_ri,
            "KKEK_Vi": kkek_vi,
            "R_i": r_i,
            "PFK_Vi": pfk_vi,
            "KEK_i_star": self.KEK_i_star,
            "W_i": wi,
            "W_i_hash": wi_hash,
        }

        return {
            "status": "ok",
            "mA3": {
                "W_i": wi,
                "W_i_hash": wi_hash
            }
        }
    
    def debug_print_authentication_a6(self) -> None:
        print("=== TBOX Authentication Step A6 ===")
        print(f"tSi = {self.current_auth_state.get('tSi')}")
        print(f"tRi = {self.current_auth_state.get('tRi_A6')}")
        print(f"V_i* = {self.current_auth_state.get('V_i_star')}")
        print(f"expected_V_i = {self.current_auth_state.get('expected_V_i')}")
        print(f"QR = {self.current_auth_state.get('QR')}")
        print(f"CEK_i = {self.current_auth_state.get('CEK_i')}")
        print(f"CTR_i = {self.current_auth_state.get('CTR_i')}")
        print(f"KCEK_i = {self.current_auth_state.get('KCEK_i')}")
        print(f"mutual_authenticated = {self.current_auth_state.get('mutual_authenticated')}")
    

    def process_authentication_a6(self, tsp_a5_result: Dict[str, Any]) -> Dict[str, Any]:

        mA5 = tsp_a5_result["mA5"]
        v_i_star = mA5["V_i"]

        t_si = self.current_auth_state["tSi"]
        t_ri = int(time.time())
        if (t_ri - t_si) >= self.delta_t:
            return {
                "status": "error",
                "reason": "timestamp_invalid"
            }

        expected_v_i = self._hash_h1(self.KEK_i_star, self.SN, self.VIN, t_si)
        if expected_v_i != v_i_star:
            return {
                "status": "error",
                "reason": "tsp_authentication_failed"
            }

        qr = self._generate_qr_from_smc()
        self.CEK_i = self._hash_h1(qr, self.KEK_i_star, self.VID)

        encrypted_cek = self._encrypt_with_kek(self.CEK_i, self.KEK_i_star)
        ctr_hex = self._current_ctr_hex(width=len(self.CEK_i))
        self.KCEK_i = self._xor_hex_strings(encrypted_cek, ctr_hex)

        self.current_auth_state.update({
            "tRi_A6": t_ri,
            "V_i_star": v_i_star,
            "expected_V_i": expected_v_i,
            "QR": qr,
            "CEK_i": self.CEK_i,
            "CTR_i": self.CTR_i,
            "KCEK_i": self.KCEK_i,
            "mutual_authenticated": True,
        })

        self.CTR_i += 1

        return {
            "status": "ok",
            "CEK_i": self.CEK_i,
            "KCEK_i": self.KCEK_i
        }