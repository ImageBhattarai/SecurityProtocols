# driver.py

from kgc import KGC
from drone import Drone
from gss import GSS
from blockchain import Blockchain
import time


iterations = 25
total_time = 0
IOD_devices = 25

for iteration in range(iterations):
    start_time = time.time()

    kgc = KGC()
    public_params = kgc.get_public_params()
    blockchain = Blockchain()

    # GSS setup
    gss = GSS("GSS_001", public_params)
    gss.generate_keys()
    gss_request = gss.create_registration_request()
    gss_kgc_response = kgc.process_parameterization_request(gss_request)
    gss.receive_kgc_response(gss_kgc_response)
    gss.verify_and_store_private_key_pair(public_params["Ts_z"])
    gss.generate_registration_parameters()

    drones = [
        Drone(f"DRONE_{i + 1:03}", public_params)
        for i in range(IOD_devices)
    ]

    # Drone setup + registration
    for drone in drones:
        drone.generate_keys()
        drone_request = drone.create_registration_request()

        drone_kgc_response = kgc.process_parameterization_request(drone_request)
        drone.receive_kgc_response(drone_kgc_response)
        drone.verify_and_store_private_key_pair(public_params["Ts_z"])

        gss_response_to_drone = gss.respond_to_drone_registration_request()
        drone.receive_gss_public_parameters(gss_response_to_drone)

        drone.generate_drone_registration_parameters()
        drone_registration_message = drone.create_gss_registration_message()

        gss.register_drone_on_blockchain(
            drone_registration_message,
            blockchain,
        )

    # Authentication with GSS
    for drone in drones:
        drone_auth_message = drone.create_auth_message_for_gss()

        gss_response = gss.process_drone_auth_message(
            drone_auth_message,
            blockchain,
        )

        session_key = drone.process_gss_response(gss_response)

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    #print(f"Iteration {iteration + 1}: {iteration_time:.6f} seconds")

average_time = total_time / iterations

print("\n=== Final Result ===")
print(f"Drones per iteration: {IOD_devices}")
print(f"Iterations: {iterations}")
print(f"Total execution time: {total_time:.6f} seconds")