from drone import Drone
from cc import CC
from gz import Gz
import time

iterations = 250
total_time = 0
IOD_devices = 100


for _ in range(iterations):
    start_time = time.time()

    cc = CC()
    gz = Gz()

    drones = [Drone() for _ in range(IOD_devices)]
    for drone in drones:
        drone.register()
        data = drone.sendIdToCC()

        GID = gz.sendGID()

        Dtk, Data = cc.receiveIdFromDrone(data)

        drone.getGID(GID)

        drone.receiveDtkFromCC(Dtk)

        gz.receiveIdFromCC(Data, Dtk)

        # Send first msg/ Send M2
        M1 = drone.sendMsgOne()
        M2 = gz.receiveMsgOne(M1)

        # Receive msg m2 -> drone/ Send M3 / Calcualte SK
        M3 = drone.receiveMsgTwo(M2)

        # Receive msg M3/Calculate SK
        gz.receiveMsgThree(M3)

    end_time = time.time()
    total_time += (end_time - start_time)       
    print(f"Iteration {_} execution time: {(end_time-start_time)*1000} ms")
        
print(f"Total execution time: {total_time * 1000} ms")
print(f"Average execution time: {((total_time)/iterations)*1000} ms")


        




