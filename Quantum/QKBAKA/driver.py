from qss import QSS
from tbox import TBOX
from tsp import TSP
import time


iterations = 25
total_time = 0
IOD_devices = 50

for _ in range(iterations):
    start_time = time.time()

    qss = QSS()
    tsp = TSP()

    registration_message = tsp.create_registration_request_r1("TSP_001")

    print("\n=== mR1 sent to QSS ===")
    print(registration_message)

    qss_response = qss.process_tsp_registration_r1(registration_message)

    print("\n=== mR2 returned by QSS ===")
    print(qss_response)

    h1_tid = registration_message["h1_tid"]
    tsp.preload_pfk_to_smc(qss.tsp_identity_db[h1_tid]["PFK_T"])

    tsp_result = tsp.process_registration_response_r2(qss_response)

    print("\n=== TSP Registration Step R3 Result ===")
    print(tsp_result)



    tboxes = [TBOX() for i in range(IOD_devices)]

    for i, tbox in enumerate(tboxes):
        tbox_registration_message = tbox.create_registration_request_r4(
            sn=f"SN_{i+1}",
            vin=f"VIN_{i+1}"
        )

        print("\n=== mR4 sent to QSS ===")
        print(tbox_registration_message)

        tbox_qss_response = qss.process_tbox_registration_r4(tbox_registration_message)

        print("\n=== mR5 returned by QSS ===")
        print(tbox_qss_response)

        if tbox_qss_response.get("status") == "ok":
            h1_sn_vin = tbox_registration_message["h1_sn_vin"]
            tbox.preload_pfk_to_smc(qss.tbox_registry[h1_sn_vin]["PFK_V"])
        else:
            print(f"TBOX {i+1} registration rejected")
            continue

        tbox_result = tbox.process_registration_response_r5(tbox_qss_response)

        print("\n=== TBOX Registration Step R3 Result ===")
        print(tbox_result)

        if tbox_result.get("status") != "ok":
            print(f"TBOX {i+1} failed at registration step R3")
            continue

        # Authentication Phase
        tbox_auth_request = tbox.create_authentication_request_a1()

        print("\n=== mA1 sent to QSS ===")
        print(tbox_auth_request)

        if tbox_auth_request.get("status") != "ok":
            print(f"TBOX {i+1} failed at A1")
            continue

        qss_auth_response = qss.process_authentication_a2(tbox_auth_request)

        print("\n=== mA2 returned by QSS ===")
        print(qss_auth_response)

        if qss_auth_response.get("status") == "ok":
            tbox.preload_pfk_vi_to_smc(qss.current_auth_session["PFK_Vi"])
        else:
            print(f"TBOX {i+1} failed at A2")
            continue

        tbox_a3_result = tbox.process_authentication_response_a3(qss_auth_response)

        print("\n=== mA3 sent to QSS ===")
        print(tbox_a3_result)

        if tbox_a3_result.get("status") != "ok":
            print(f"TBOX {i+1} failed at A3")
            continue

        qss_a4_response = qss.process_authentication_a4(tbox_a3_result)

        if qss_a4_response.get("status") == "ok":
            tsp.preload_pfk_ti_to_smc(qss.current_auth_session["PFK_Ti"])
        else:
            print(f"TBOX {i+1} failed at A4")
            continue

        tsp.preload_vehicle_identity(tbox.SN, tbox.VIN)

        tsp_a5_result = tsp.process_authentication_a5(qss_a4_response)

        print("\n=== mA5 sent to TBOX ===")
        print(tsp_a5_result)

        if tsp_a5_result.get("status") != "ok":
            print(f"TBOX {i+1} failed at A5")
            continue

        tbox_a6_result = tbox.process_authentication_a6(tsp_a5_result)

        print("\n=== Authentication Step A6 Result ===")
        print(tbox_a6_result)

        if tbox_a6_result.get("status") != "ok":
            print(f"TBOX {i+1} failed at A6")
            continue
    
    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")