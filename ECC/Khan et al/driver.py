# driver.py
from server import SmartGridServer
from user import User
import time


iterations = 25
total_time = 0
IOD_devices = 20

for _ in range(iterations):
    start_time = time.time()

    server = SmartGridServer(curve_name="secp256r1")
    published = server.initialize()


    users = [User() for _ in range(IOD_devices)]
    #user = User() 
    for user in users:
        user.receive_public_params(published)

        msg1 = user.registration_step1_create_msg()
        #print("Reg Step1 msg to server:", {k: (v if k != "R1" else v.hex()) for k, v in msg1.items()})
        msg2 = server.process_registration_step2(msg1)
        user.registration_step3_finalize(msg2)

        # Login and auth pahse
        msg_login = user.login_step1_create_msg()

        msg_a2 = server.process_login_step2(msg_login)

        # Step 3

        sk_user = user.login_step3_process_ma2(msg_a2)

        print("\nUser session key:")
        print("SK_US =", sk_user.hex())

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")
