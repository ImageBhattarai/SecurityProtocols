from drone import Drone
from drone import Dronej
import time


iterations = 20
total_time = 0

IOD_Devices = int(50)

for _ in range(iterations):
    start_time = time.time()

    drones = [Drone() for _ in range(IOD_Devices)]
    drones_j = [Dronej() for _ in range(IOD_Devices)]

    for i in range(IOD_Devices):

        # Enrollment phase
        response_i = drones[i].register()
        response_j = drones_j[i].register()

        # Drone i sends response 
        id_i, id_j, che_i1, che_i2, che_i3 = drones[i].sendM0(drones_j[i].ID, response_i)
        # Drone j sends response 
        id_j, id_i, che_j1, che_j2, che_j3 = drones_j[i].sendM0(drones[i].ID, response_j)

        # M1
        id_i, id_j, alpha_j1, alpha_j2 = drones[i].sendM1(drones_j[i].ID, che_j1, che_j2, che_j3)
        id_j, id_i, alpha_i1, alpha_i2 = drones_j[i].sendM1(drones[i].ID, che_i1, che_i2, che_i3)

        # Receive M1
        drones[i].receiveM1(alpha_i1, alpha_i2)
        drones_j[i].receiveM1(alpha_j1, alpha_j2)

        # Enrollment complete

        # Authentication phase => call functions sendMsgOne, sendMsgTwo and so on

        Msg0 = drones[i].sendMsg0(drones_j[i].ID)

        Msg1 = drones_j[i].sendMsg1(Msg0, drones[i].ID)

        ## TODO STEP4, Verify

        Msg2 = drones[i].sendMsg2(Msg1, drones_j[i].ID)

        Msg3 = drones_j[i].sendMsg3(Msg2, drones[i].ID)


        Msg4 = drones[i].sendMsg4(Msg3, drones_j[i].ID)
    
        # Final verification after receiving msg4
        drones_j[i].receiveMsg4(Msg4)
    
    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")

print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")

        
        



