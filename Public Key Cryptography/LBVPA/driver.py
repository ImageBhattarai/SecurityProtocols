# driver.py

from trusted_authority import TrustedAuthority
from vehicle import Vehicle
from fog_node import FogNode
import time

iterations = 5
total_time = 0
IOD_devices = 25

for iteration in range(iterations):
    start_time = time.time()

    ta = TrustedAuthority()
    public_params = ta.get_public_params()

    fog_node = FogNode(
        IDFj="FOG_NODE_001",
        public_params=public_params,
    )

    fog_registration_request = fog_node.create_registration_request()
    fog_registration_response = ta.register_fog_node(fog_registration_request)
    fog_node.receive_registration_response(fog_registration_response)

    vehicles = [
        Vehicle(
            IDi=f"VEHICLE_{i + 1:03}",
            UIDi=f"USER_{i + 1:03}",
            PWi="password123",
            public_params=public_params,
        )
        for i in range(IOD_devices)
    ]

    for vehicle in vehicles:
        registration_request = vehicle.create_registration_request()
        vehicle_registration_response = ta.register_vehicle(registration_request)
        vehicle.receive_registration_response(vehicle_registration_response)


        login_success = vehicle.login(
            IDi=vehicle.IDi,
            UIDi=vehicle.UIDi,
            PWi=vehicle.PWi,
        )

        if not login_success:
            raise ValueError(f"Login failed for {vehicle.IDi}")

        vehicle_auth_message = vehicle.create_authentication_message()

        fog_response_message = fog_node.process_vehicle_authentication_message(
            vehicle_auth_message
        )

        session_key = vehicle.process_fog_response(fog_response_message)

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    print(f"Iteration {iteration + 1}: {iteration_time:.6f} seconds")

#average_time = total_time / iterations

print("\n=== Final Result ===")
print(f"Vehicles per iteration: {IOD_devices}")
print(f"Iterations: {iterations}")
print(f"Total execution time: {total_time:.6f} seconds")