# driver.py
from device import DeviceDn
from gateway import GatewayGW
import time

iterations = 50
total_time = 0
IOD_devices = 50

for _ in range(iterations):
    start_time = time.time()

    gw = GatewayGW()

    devices = [
    DeviceDn(
        device_name=f"Dn{i}",
        ID_n=f"device-{i:03}",
        PW_n=f"pw-{i:03}"
    )
    for i in range(IOD_devices)
]

    for dn in devices:

        #dn = DeviceDn(device_name="Dn1", ID_n="device-001", PW_n="pw-strong-001")

        # Device computes PID/PIN and sends securely to GW
        dn.set_params(p=gw.p, delta_t=gw.delta_t)
        
        msg = dn.registration_step_1_2()
        gw.receive_registration_step_1_2(msg)

        # GW performs step 3 and replies
        gw_reply = gw.registration_step_3(dn.ID_n, msg)

        # Device performs step 4 and stores persistent values
        dn.registration_step_4(gw_reply)

        print("\n=== Registration Step 3–4 Complete ===")

        login_req = dn.mutual_auth_step_1_create_login()

        gw_result = gw.mutual_auth_step_2_3_process_login(dn.ID_n, login_req)

        resp = gw_result["resp"]
        SK_gw = gw_result["SK_t"]

        SK_dev = dn.mutual_auth_step_4_process_gateway_reply(resp, delta_t=gw.delta_t)

        print("\nSK match:", SK_dev == SK_gw)
        
    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")
