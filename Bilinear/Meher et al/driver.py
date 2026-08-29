from network_manager import NetworkManager
from client import Client
from application_provider import ApplicationProvider
import time

iterations = 25
total_time = 0
IOD_devices = 50

for _ in range(iterations):
    start_time = time.time()
    nm = NetworkManager()
    public_params = nm.get_public_parameters()
    ap = ApplicationProvider("ap_001", public_params)



    clients = [Client(f"client_{i+1}", public_params) for i in range(IOD_devices)]
    for client in clients:
        cid = client.send_identity()

        client_reg = nm.register_client(cid)


        client.receive_registration_data(
            client_reg["r_c"],
            client_reg["right_c"],
            client_reg["Q_ID"]
        )


        apid = ap.send_identity()

        ap_reg = nm.register_ap(apid)

        # NM sends secret y_AP to AP
        ap.receive_registration_data(ap_reg["y_AP"])

        # NM publishes q_AP and Q_AP
        ap.set_published_public_keys(ap_reg["q_AP"], ap_reg["Q_AP"])
        client.set_ap_public_keys(ap_reg["q_AP"], ap_reg["Q_AP"])

        auth_msg_1 = client.generate_authentication_message_1()

        # Step 4-5-6
        print("===== D. Authentication Phase - AP Processing =====")
        ap_result = ap.authenticate_client_message_1(auth_msg_1["message_to_ap"])


        client_msg = client.process_ap_message_2(ap_result)

        session_key = ap.verify_client_final_auth(client_msg)

        print("Final session key =", session_key["session_key"])

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")
