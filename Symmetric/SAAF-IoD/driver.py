from drone import Drone
from gs import GS
from user import User
import time
import psutil


IOD_Devices = 50
iterations = 250
total_time = 0


for _ in range(iterations):
    start_time = time.time()

    gs = GS()
    gs.register()

    drones = [Drone() for _ in range(IOD_Devices)]
    user = [User() for _ in range(IOD_Devices)]

    for i in range(IOD_Devices): 
        
         
        SID, DSK, DP1, SID_1 = drones[i].register()
        SP1, SP11 = user[i].register()

        gs.getDSK(SID, DSK, DP1, SID_1)
        T_GSK_SP11, r_SID, T_DSK_SP11, GID = gs.getSP1(SP1, SP11)
        # Step uep2
        user[i].uep2(T_GSK_SP11, r_SID, T_DSK_SP11, GID)

        # Drone access phase
        Me1 = user[i].DAP1()

        #Ground station receives Me1
        Me2 = gs.DAP3(Me1)

        #Drone receives Me2
        Me3 = drones[i].DAP4(Me2, SP1, GID)

        #User receives Me3
        user[i].DAP5(Me3)

        

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")

print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")

# # Get memory
# def get_memory_info():
#     process = psutil.Process()
#     memory_info = process.memory_info()
    
#     virtual_memory = memory_info.vms / (1024 ** 2)
#     resident_memory = memory_info.rss / (1024 ** 2)
    
#     print(f"Virtual memory: {virtual_memory}\nResident memory: {resident_memory}")
#     return resident_memory


# get_memory_info()