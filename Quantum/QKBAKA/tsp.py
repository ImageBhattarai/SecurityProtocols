import hashlib
import secrets
from typing import Dict, Any
import time

class TSP:
    def __init__(self):
        self.TID = None
        self.h1_tid = None

        # simulate local SMC contents
        self.smc = {}

        # will be filled in Step R3 later
        self.NID = None
        self.delta_t = 60
        self.current_auth_state = {}
        self.KEK_i_star = None

    # ---------------------------
    # Helper functions
    # ---------------------------

    def preload_pfk_ti_to_smc(self, pfk_ti: str) -> None:
        self.smc["PFK_Ti"] = pfk_ti

    def _hash_h1(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha256(joined.encode()).hexdigest()

    def preload_pfk_to_smc(self, pfk_t: str) -> None:

        self.smc["PFK_T"] = pfk_t

    def _xor_hex_strings(self, hex1: str, hex2: str) -> str:
        x = int(hex1, 16) ^ int(hex2, 16)
        width = max(len(hex1), len(hex2))
        return f"{x:0{width}x}"


    def _decrypt_with_pfk(self, ciphertext_hex: str, pfk_hex: str) -> str:

        return self._xor_hex_strings(ciphertext_hex, pfk_hex)
    
    def preload_vehicle_identity(self, sn: str, vin: str) -> None:

        self.smc["SN"] = sn
        self.smc["VIN"] = vin

    # ---------------------------
    # TSP registration - Step R1
    # ---------------------------

    def create_registration_request_r1(self, tid: str) -> Dict[str, Any]:
        """
        Step R1:
        - choose TID
        - compute h1(TID)
        - send mR1 = {h1(TID)}
        """
        self.TID = tid
        self.h1_tid = self._hash_h1(self.TID)

        return {
            "h1_tid": self.h1_tid
        }


    def process_registration_response_r2(self, qss_response: Dict[str, Any]) -> Dict[str, Any]:
        if qss_response.get("status") != "ok":
            return {
                "status": "error",
                "reason": "registration_rejected"
            }

        if "PFK_T" not in self.smc:
            return {
                "status": "error",
                "reason": "missing_pfk_in_smc"
            }

        nid_xor_pfk_t = qss_response["mR2"]
        pfk_t_star = self.smc["PFK_T"]

        self.NID = self._xor_hex_strings(nid_xor_pfk_t, pfk_t_star)

        return {
            "status": "ok",
            "NID": self.NID
        }
    def debug_print_authentication_a5(self) -> None:
        print("=== TSP Authentication Step A5 ===")
        print(f"tSi = {self.current_auth_state.get('tSi')}")
        print(f"tRi = {self.current_auth_state.get('tRi')}")
        print(f"PFK_Ti = {self.current_auth_state.get('PFK_Ti')}")
        print(f"NID* = {self.current_auth_state.get('NID_star')}")
        print(f"KEK_i* = {self.current_auth_state.get('KEK_i_star')}")
        print(f"h(SN||VIN)* = {self.current_auth_state.get('h_sn_vin_star')}")
        print(f"SN* = {self.current_auth_state.get('SN_star')}")
        print(f"VIN* = {self.current_auth_state.get('VIN_star')}")
        print(f"V_i* = {self.current_auth_state.get('V_i_star')}")

    def process_authentication_a5(self, qss_a4_response: Dict[str, Any]) -> Dict[str, Any]:

        mA4 = qss_a4_response["mA4"]
        kkek_ti = mA4["KKEK_Ti"]
        s_i = mA4["S_i"]
        w_i = mA4["W_i"]
        t_si = mA4["tSi"]

        t_ri = int(time.time())
        if (t_ri - t_si) >= self.delta_t:
            return {
                "status": "error",
                "reason": "timestamp_invalid"
            }

        pfk_ti = self.smc["PFK_Ti"]

        nid_star = self._xor_hex_strings(s_i, self._hash_h1(pfk_ti))
        if nid_star != self.NID:
            return {
                "status": "error",
                "reason": "nid_verification_failed"
            }

        encrypted_kek = self._xor_hex_strings(kkek_ti, self.NID)
        self.KEK_i_star = self._decrypt_with_pfk(encrypted_kek, pfk_ti)

        h_sn_vin_star = self._xor_hex_strings(w_i, self.KEK_i_star)

        sn_star = self.smc["SN"]
        vin_star = self.smc["VIN"]
        expected_h_sn_vin = self._hash_h1(sn_star, vin_star)

        if h_sn_vin_star != expected_h_sn_vin:
            return {
                "status": "error",
                "reason": "vehicle_authentication_failed"
            }

        v_i_star = self._hash_h1(self.KEK_i_star, sn_star, vin_star, t_si)

        self.current_auth_state = {
            "tSi": t_si,
            "tRi": t_ri,
            "KKEK_Ti": kkek_ti,
            "S_i": s_i,
            "W_i": w_i,
            "PFK_Ti": pfk_ti,
            "NID_star": nid_star,
            "KEK_i_star": self.KEK_i_star,
            "h_sn_vin_star": h_sn_vin_star,
            "SN_star": sn_star,
            "VIN_star": vin_star,
            "V_i_star": v_i_star,
        }

        return {
            "status": "ok",
            "mA5": {
                "V_i": v_i_star
            }
        }