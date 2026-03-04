import secrets
import random
import time
from gs import GS
from drone import Drone
from user import User

IOD_Devices = 100
iterations = 200
total_time = 0

for _ in range(iterations):
    start_time = time.time()

    gs = GS()
    user = User()

    drones = [Drone() for _ in range(IOD_Devices)]

    # Enrollment phase 
    # GS Enrollment
    ID_GS, K_GS, GID_GS = gs.register()

    for drone in drones:
        
        # Drone Enrollment
        id_d = random.randint(0, int(time.time()))
        ch_d = random.randint(0, id_d)
        msg_for_gs = drone.enroll(ch_d, id_d) # ESD-1

        # ESD-2
        gs.enroll_drone(msg_for_gs)

        # User enrollment
        id_u = f"user_{random.randint(0, 1_000_000)}"
        pw_u = secrets.token_hex(4) 
        bio  = secrets.token_hex(8)     

        # ENU - 1
        msg_user_to_gs = user.enroll_step1(id_u, pw_u, bio)
        # ENU - 2
        msg_gs_to_user = gs.user_enroll_step2(msg_user_to_gs)
        # ENU - 3
        msg_user_final = user.enroll_step3(msg_gs_to_user, target_sid=drone.SID)


        # ----LOGIN & KEY AGREEMENT PHASE ----#
        bio_login = bio
        MG1 = user.login_generate_MG1(bio_login)

        #Algorithm 2
        MG2 = gs.verify_MG1_and_generate_MG2(MG1)

        #Algorithm 3
        MG3 = drone.verify_MG2_and_generate_MG3(MG2)

        #Algorithm 4
        result = gs.verify_MG3(MG3)
        print(result)

        if result["status"] == "authentication successful":
            # New biometric + password (you can randomize or input them)
            new_pw  = "new_password123"
            new_bio = "new_fingerprint_sample"

            update_msg = user.update_bio_password(new_pw, new_bio)
            gs.apply_user_update(update_msg)
    
    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")

print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")