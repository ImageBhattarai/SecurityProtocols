# driver.py

from drone import Drone
from connected_server import ConnectedServer
from blockchain import Blockchain
from user import User
import time


iterations = 10
total_time = 0
uav_devices = 25

password = "pass123"
biometric_sample = "fingerprint_sample_001"


for iteration in range(iterations):
    start_time = time.time()

    blockchain = Blockchain()
    server = ConnectedServer(server_id="CS1")

    drones = [
        Drone(drone_id=f"DRONE_{i + 1:03}")
        for i in range(uav_devices)
    ]

    users = [
        User(user_id=f"USER_{i + 1:03}")
        for i in range(uav_devices)
    ]

    # Drone registration: DR1 + DR2
    for drone in drones:
        server.drone_registration(
            drone,
            blockchain
        )

        c_dri = drone.complete_registration()

        server.store_drone_commitment(
            drone.pid_drone,
            c_dri
        )

    # User registration: UR1 + UR2 + UR3 + UR4
    for user in users:
        server.user_registration_ur1(user)

        ur2_data = user.complete_registration_ur2(
            password=password,
            biometric_sample=biometric_sample,
            allow_list=[drone.pid_drone for drone in drones]
        )

        server.store_user_registration_ur2(
            user,
            ur2_data["ECj"],
            ur2_data["AllowListU"]
        )

        ur3_data = server.user_registration_ur3(
            user=user,
            blockchain=blockchain,
            ec_user=ur2_data["ECj"],
            allow_list=ur2_data["AllowListU"]
        )

        user.store_registration_ur4(
            proofs=ur3_data["proofs"],
            slist=ur3_data["slist"],
            version=ur3_data["version"]
        )

    # Authentication: A1 + A2 + A3 + A4
    for i, user in enumerate(users):
        target_drone = drones[i]

        a1_message = user.login_a1(
            password=password,
            biometric_sample=biometric_sample,
            target_drone_pid=target_drone.pid_drone
        )

        a2_message = server.process_a2(
            a1_message=a1_message,
            blockchain=blockchain
        )

        a3_message = target_drone.process_a3(
            a2_message
        )

        user_session_key = user.process_a4(
            a3_message=a3_message,
            target_drone_pid=target_drone.pid_drone,
            x1=a1_message["x1"]
        )

        if user_session_key != target_drone.session_key:
            raise ValueError(
                f"Session key mismatch for {user.user_id} and {target_drone.drone_id}"
            )

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    print(f"Iteration {iteration + 1}: {iteration_time:.6f} seconds")


print("\n=== Final Result ===")
print(f"Users per iteration: {uav_devices}")
print(f"Drones per iteration: {uav_devices}")
print(f"Iterations: {iterations}")
print(f"Total execution time: {total_time:.6f} seconds")