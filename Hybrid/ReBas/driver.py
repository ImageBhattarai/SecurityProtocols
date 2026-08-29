# driver.py

from system_admin import SystemAdmin
from ground_station import GroundStation
from blockchain import Blockchain
from drone import Drone
import time


iterations = 20
total_time = 0
iod_devices = 25

task_type = "camera"


for iteration in range(iterations):
    start_time = time.time()

    blockchain = Blockchain()
    sa = SystemAdmin()

    gs1 = GroundStation("GS_001")
    gs2 = GroundStation("GS_002")

    gs1.public_key = sa.generate_ground_station_keys(gs1)
    gs2.public_key = sa.generate_ground_station_keys(gs2)

    sa.initialize_system(blockchain)

    drones = [
        Drone(f"DRONE_{i + 1:03}")
        for i in range(iod_devices)
    ]

    # Drone enrollment
    for drone in drones:
        drone_enrollment_request = drone.enroll(sa)

        gs1.enroll_drone(
            drone,
            drone_enrollment_request,
            blockchain
        )

    # Authentication + key negotiation
    for drone in drones:
        auth_request = drone.create_authentication_request(
            system_admin=sa,
            blockchain=blockchain,
            target_ground_station=gs2,
            task_type=task_type
        )

        gs2.process_authentication_request(
            auth_request=auth_request,
            system_admin=sa,
            blockchain=blockchain
        )

        auth_response = gs2.complete_authentication_response(
            auth_request=auth_request,
            system_admin=sa
        )

        drone_session_key = drone.process_authentication_response(
            auth_response
        )

        if drone_session_key != gs2.session_key:
            raise ValueError(
                f"Session key mismatch for {drone.drone_id}"
            )

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    print(
        f"Iteration {iteration + 1}: "
        f"{iteration_time:.6f} seconds"
    )


print("\n=== Final Result ===")
print(f"Drones per iteration: {iod_devices}")
print(f"Iterations: {iterations}")
print(f"Total execution time: {total_time:.6f} seconds")