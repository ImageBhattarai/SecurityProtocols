from server import Server
from user import User
from device import Device
import time

iterations = 25
total_time = 0
IOD_devices = 50

for _ in range(iterations):
    start_time = time.time()

    server = Server()
    server.setup_phase()

    users = [User(q=server.q) for i in range(IOD_devices)]

    #user = User(q=server.q)
    for user in users:

        registration_message = user.start_registration(
            user_id="user123",
            password="pass123"
        )

        user.debug_print_registration_start()

        print("\n=== Message sent to server ===")
        print(registration_message)

        smart_card_data = server.process_registration(registration_message)

        print("\n=== Smart card issued by server ===")

        user.receive_smart_card(smart_card_data)

        login_ok = user.login_step_1("user123", "pass123")
        print("\n=== Login Step 1 Result ===")
        print(login_ok)

        login_message = user.login_step_2()

        print("\n=== Login Step 2 Message sent to server ===")
        print(login_message)

        server_response = server.process_login_step_3(login_message)

        print("\n=== Server Response from Login Step 3 ===")
        print(server_response)

        if server_response.get("status") == "ok":
            server.debug_print_login_step_3()

        server_ok = user.login_step_4(server_response)

        print("\n=== Login Step 4 Result ===")
        print(server_ok)

        access_control_messages = server.start_access_control_phase()

        print("\n=== Access Control Step 1 Messages ===")
        print(access_control_messages)


        user_access_result = user.process_access_control_step_2(
            access_control_messages["user_message"]
        )

        print("\n=== Access Control Step 2 Result ===")
        print(user_access_result)

        device = Device()


        device.receive_server_data(access_control_messages["device_message"])

        device_result = device.process_access_control_step_3(
            user_access_result["device_message"]
        )

        print("\n=== Access Control Step 3 Result ===")
        print(device_result)


    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")
