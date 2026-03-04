from ground_station import GroundStation
from blockchain import PrivateBlockchain
from drone import Drone
import time


iterations = 50
total_time = 0
IOD_devices = 50

for _ in range(iterations):
    start_time = time.time()

    ledger = PrivateBlockchain()

    Gj = GroundStation("Gj")

    #p = 2147483647
    p = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16
        )

    x = 5

    Gj.system_initialization(p=p, x=x)

    pub = Gj.get_public_info()

    print("\nSystem Parameters Published")
    print(pub)

    drones = [Drone("Drone_", pub["params"]) for _ in range(IOD_devices)]
    for drone in drones:


        # Drone performs registration
        msg = drone.register()

        print("\nDrone Registration Message")
        print(msg)

        # Secure channel delivery
        ledger.put_registration(msg["RID"], msg["PT"])

        PU_Gk = Gj.pug

        auth_request, r_next, PR_pol = drone.create_auth_request(PU_Gk)

        result = Gj.verify_and_respond(auth_request, ledger, gk_id="Gk")

        rep = result["rep"]
        SK_gs = result["SK"]

        SK_drone = drone.process_auth_response(rep, gk_id="Gk", r_next=r_next)

        print("\nDrone Session Key:", SK_drone)
        print("GS Session Key   :", SK_gs)
        print("MATCH:", SK_drone == SK_gs)

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")
