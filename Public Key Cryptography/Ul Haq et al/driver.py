# driver.py

from registration_center import RegistrationCenter
from user import User
from server import Server
import time


iterations = 5
total_time = 0
IOD_devices = 25

for iteration in range(iterations):
    start_time = time.time()

    rc = RegistrationCenter()
    public_params = rc.get_public_params()

    server = Server(
        IDSj="SERVER_001",
        public_params=public_params,
    )

    server_registration_request = server.create_registration_request()
    server_registration_response = rc.register_server(server_registration_request)
    server.receive_registration_response(server_registration_response)

    users = [
        User(
            IDUi=f"USER_{i + 1:03}",
            PWUi="password123",
            public_params=public_params,
        )
        for i in range(IOD_devices)
    ]

    for user in users:
        user_registration_request = user.create_registration_request()
        registration_response = rc.register_user(user_registration_request)
        user.receive_registration_response(registration_response)

    for user in users:
        login_success = user.login(
            IDUi_input=user.IDUi,
            PWUi_input=user.PWUi,
        )

        if not login_success:
            raise ValueError(f"Login failed for {user.IDUi}")

        user_auth_message = user.create_mutual_auth_message(server.public_info)

        server_response = server.process_user_auth_message(
            user_auth_message,
            public_params,
        )

        session_key = user.process_server_response(
            server_response,
            server.public_info,
        )

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    print(f"Iteration {iteration + 1}: {iteration_time:.6f} seconds")

#average_time = total_time / iterations

print("\n=== Final Result ===")
print(f"Users per iteration: {IOD_devices}")
print(f"Iterations: {iterations}")
print(f"Total execution time: {total_time:.6f} seconds")