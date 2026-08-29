import hashlib
import time
from typing import Dict, Any


class Device:
    def __init__(self):
        self.delta_t = 60
        self.secure_channel_data = {}
        self.current_access_control = {}

    def _hash_h1(self, *parts: Any) -> str:
        joined = "||".join(str(part) for part in parts)
        return hashlib.sha256(joined.encode()).hexdigest()

    def receive_server_data(self, device_message: Dict[str, Any]) -> None:

        self.secure_channel_data = device_message

    def process_access_control_step_3(self, user_device_message: Dict[str, Any]) -> Dict[str, Any]:
        """
        Access Control Phase - Step 3

        Device:
        - checks |T5 - T4| <= delta_t
        - computes pi' = H1(ID_it || T4)
        - checks whether pi == pi'
        - if valid, authenticates user and computes Kt = H1(ID_it || K || T3)
        """
        if not self.secure_channel_data:
            raise ValueError("Device has not received secure channel data from server.")

        pi = user_device_message["pi"]
        T4 = user_device_message["T4"]

        ID_it = self.secure_channel_data["ID_it"]
        T3 = self.secure_channel_data["T3"]
        K = self.secure_channel_data["K"]

        T5 = int(time.time())

        if abs(T5 - T4) > self.delta_t:
            return {"status": "error", "reason": "timestamp_invalid"}

        pi_prime = self._hash_h1(ID_it, T4)

        if pi != pi_prime:
            return {"status": "error", "reason": "pi_mismatch"}

        Kt = self._hash_h1(ID_it, K, T3)

        self.current_access_control = {
            "ID_it": ID_it,
            "T3": T3,
            "T4": T4,
            "T5": T5,
            "K": K,
            "pi": pi,
            "pi_prime": pi_prime,
            "Kt": Kt,
            "user_authenticated": True,
        }

        return {
            "status": "ok",
            "Kt": Kt,
        }

    def debug_print_access_control_step_3(self) -> None:
        print("\n=== Access Control Step 3 ===")
        print(f"ID_it = {self.current_access_control.get('ID_it')}")
        print(f"T3 = {self.current_access_control.get('T3')}")
        print(f"T4 = {self.current_access_control.get('T4')}")
        print(f"T5 = {self.current_access_control.get('T5')}")
        print(f"pi = {self.current_access_control.get('pi')}")
        print(f"pi_prime = {self.current_access_control.get('pi_prime')}")
        print(f"Kt = {self.current_access_control.get('Kt')}")
        print(f"user_authenticated = {self.current_access_control.get('user_authenticated')}")