# driver.py
from ts import TrustedServer
from drone import Drone
from gs import GroundStation
import os
import base64
import time

iterations = 5
total_time = 0
IOD_devices = 20

for _ in range(iterations):
    start_time = time.time()

    ts = TrustedServer()
    public = ts.publish_parameters()

    drones = [Drone(public_params=public) for _ in range(IOD_devices)]
    gs = GroundStation(public_params=public)

    reg3 = gs.create_reg3()
    resp_gs = ts.process_reg3(reg3)
    if resp_gs.get("status") != "accepted":
        raise RuntimeError(f"GS registration failed: {resp_gs}")
    reg4 = resp_gs["Reg4"]
    ok_gs = gs.finish_registration(reg4)
    if not ok_gs:
        raise RuntimeError("GS finish_registration verification failed")

    beta_j = os.urandom(32)
    gs.finalize_step5_and_store_smartcard(beta_j)

    for drone in drones:
        reg1 = drone.create_reg1()
        resp = ts.process_reg1(reg1)
        if resp.get("status") != "accepted":
            raise RuntimeError(f"Drone reg1 rejected: {resp}")
        reg2 = resp["Reg2"]

        ok = drone.finish_registration_step4(reg2)
        print("Drone registration Step 4:", ok)

        # Mutual auth
        dreq = drone.create_dreq()
        gs.IDi_sim = drone.IDi
        ok_auth = gs.process_dreq(dreq)
        print("GS verification of drone:", ok_auth)

        beta_j_star = beta_j
        gres = gs.create_gres(beta_j_star)

        expected_pidj = base64.b64decode(gs.smart_card["PIDj"])
        ok4 = drone.process_gres_step4(gres, expected_pidj=expected_pidj)
        print("Drone Step 4 (verify GRes):", ok4)

        dauth1 = drone.create_dauth1()
        print("Drone -> GS DAuth1:", dauth1)

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")

