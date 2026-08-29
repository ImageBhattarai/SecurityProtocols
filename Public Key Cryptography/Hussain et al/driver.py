# driver.py

from gss import GSS
from drone import Drone
from user import User
import time


iterations = 5
total_time = 0
IOD_devices = 25

for iteration in range(iterations):
    start_time = time.time()

    gss = GSS()
    public_params = gss.get_public_params()

    user = User(public_params)

    registration_request = user.start_registration(
        IDi="USER_001"
    )

    Ri = gss.register_user(
        registration_request["RIDi"]
    )

    user.complete_registration(
        Ri=Ri,
        PWDi="password123",
        BIOi="user_biometric_sample"
    )

    drones = [
        Drone(public_params)
        for _ in range(IOD_devices)
    ]

    for idx, drone in enumerate(drones, start=1):
        gss.predeploy_drone(drone, idx)

    for drone in drones:
        msg1 = user.create_login_request(
            IDi_input="USER_001",
            PWDi_input="password123",
            BIOi_input="user_biometric_sample",
            IDDRj=drone.IDDRj,
        )

        msg2 = gss.process_login_request(msg1)

        msg3 = drone.process_gss_message(msg2)

        session_key = user.process_drone_response(
            msg3,
            drone.IDDRj,
        )

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    print(f"Iteration {iteration + 1}: {iteration_time:.6f} seconds")

#average_time = total_time / iterations

print("\n=== Final Result ===")
print(f"Drones per iteration: {IOD_devices}")
print(f"Iterations: {iterations}")
print(f"Total execution time: {total_time:.6f} seconds")