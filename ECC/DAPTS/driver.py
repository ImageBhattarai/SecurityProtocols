# driver.py
from gss import GSS
from drone import Drone, DronePreload
from user import User
import time


IOD_devices = 20
iterations = 20
total_time = 0


for itr_idx in range(iterations):
    start_time = time.time()

    gss = GSS(curve_name="secp256r1")
    public = gss.publish_parameters()

    drones = []
    for _ in range(IOD_devices):
        preload = gss.provision_drone()
        drone = Drone(
            public_params=public,
            preload=DronePreload(
                IDDj=preload["IDDj"],
                CDj=preload["CDj"],
                IDgss=preload["IDgss"],
            ),
        )
        drones.append(drone)

    for drone in drones:
        user = User(public)

        reg_msg = user.create_registration_request()
        resp_user = gss.process_user_registration(reg_msg)

        user.finalize_registration(resp_user)

        # Step C
        target_IDDj = list(gss.drone_db.keys())[0]

        login = user.aka1_login(user.IDUi, user.SIUi)
        #print("AKA1 login:", login["status"])

        msg1 = user.aka2_build_msg1(target_IDDj)
        # AKA3
        resp3 = gss.process_msg1(msg1)

        resp4 = gss.aka4_verify_user()
        #print("AKA4 (user auth):", resp4["status"])

        # AKA5
        msg2 = gss.aka5_build_msg2()
        print("AKA5 MSG2 fields:", msg2.keys())

        # find the targeted drone by IDDj
        target_id = gss._aka["IDDj"]
        target_drone = next(d for d in drones if d.IDDj == target_id)

        msg3 = target_drone.process_msg2_and_build_msg3(msg2)
        #print("AKA6 MSG3 status:", msg3["status"])
        #print("MSG3 fields:", {k for k in msg3.keys() if k != "status"})

        result7 = user.aka7_process_msg3(msg3, IDDj=gss._aka["IDDj"])
        print("AKA7:", result7["status"])
        if result7["status"] == "accepted":    
            skud = result7["SKUD"]
            skdu = target_drone._aka["SKDU"]
            print("Session key match (SKDU==SKUD):", skdu == skud)

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {itr_idx} execution time: {(end_time-start_time)*1000} ms")

print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")
