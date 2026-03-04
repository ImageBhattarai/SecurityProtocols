# driver.py
import time

from ca import CA
from iot_device import IoTDevice
from gateway import Gateway

IOT_DEVICES = 50
iterations = 250
total_time = 0.0

for it in range(iterations):
    start = time.time()

    ca = CA()
    gw = Gateway("G_1")
    devices = [IoTDevice(device_id=f"IoT_{i}") for i in range(IOT_DEVICES)]

    for dev in devices:
        # CA -> IoT: PF(CF0), PF(CF1)
        msg_ca_to_iot = ca.generate_CF0_CF1()
        dev.receive_pf_from_ca(msg_ca_to_iot)

        # IoT -> CA: ID, PD1(C1), PF(CF0), PF(CF1)
        msg_iot_to_ca = dev.build_registration_message()

        # CA -> IoT: Tj, K0 (and CA stores its state)
        msg_ca_back = ca.register_iot(msg_iot_to_ca)

        # IoT stores (Tj, C1) and Kp = K0
        dev.finalize_registration(msg_ca_back)

        req = gw.build_registration_request()     # IDg -> CA
        resp = ca.register_gateway(req)           # MK||K0||r0 -> G
        gw.finalize_registration(resp)

        # Registration complete (Fig. 4)
        r1 = gw.receive_hello_and_send_r1()

        # IoT computes and sends bundle
        bundle = dev.build_first_auth_message(r1)
        gw.receive_first_auth_bundle(bundle)


        msg_to_ca = gw.build_msg_to_ca()

        ca_reply = ca.process_gateway_msg_E1(msg_to_ca)
        

        # ---- Gateway processing ----
        msg2 = gw.process_ca_reply_and_build_msg2(ca_reply)


        D_IG = msg2["D_IG"]
        M2   = msg2["M2"]

        iot_result = dev.process_msg2_and_build_Khat(
            D_IG=D_IG,
            M2=M2,
            r1=gw.r1,
            r3_star=gw.last_msg_from_iot["r3_star"]
        )

    end = time.time()
    iter_time = end - start
    total_time += iter_time
    print(f"Iteration {it+1}/{iterations} time: {iter_time*1000:.3f} ms")

print("\n========== SUMMARY ==========")
print(f"Total execution time   : {total_time*1000:.3f} ms")
print(f"Average execution time : {(total_time/iterations)*1000:.3f} ms")
print("=============================")
