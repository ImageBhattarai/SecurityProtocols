from cloud_server import CloudServerCS
from fog_server import FogServerFS
from vehicle import VehicleVi
import time

iterations = 50
total_time = 0
IOD_devices = 50

for _ in range(iterations):
    start_time = time.time()

    cs = CloudServerCS("CS1")
    params = cs.system_init()

    fs = FogServerFS("FSj1", p=params.p, x=params.x)

    # Step 1: FS -> CS
    req = fs.create_registration_request()

    # Step 2: CS registers FS and returns psd_j
    psd_j = cs.register_fog_server(req)

    # FS stores psd_j
    fs.finalize_registration(psd_j)

    vehicles = [VehicleVi(f"V_{i+1}", p=params.p, x=params.x) for i in range(IOD_devices)]

    for vi in vehicles:

        vi = VehicleVi("V1", p=params.p, x=params.x)

        # Vehicle Registration
        v_req = vi.create_registration_request()

        # Step 2: CS -> V
        v_payload = cs.register_vehicle(v_req)
        vi.finalize_registration(v_payload)

        # Step 4-5
        vi.driver_biometric_registration(bio_input="driver-fingerprint-sample")
        vi.publish_to_fog_ledger(fs)

        # Authentication 1-2
        M1 = vi.login_step1_create_M1(
            bio_input="driver-fingerprint-sample",
            Pub_cs=params.Pub_cs
        )

        M2 = fs.login_step3_process_M1_and_build_M2(M1, Pub_cs=params.Pub_cs, delta_t=60)

        M3 = cs.login_step4_process_M2_and_build_M3(M2, delta_t=60)

        M4 = fs.login_step5_process_M3_and_build_M4(M3, delta_t=60)

        session_keys = vi.login_step6_process_M4(M4)

        print("Authentication complete")

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")
