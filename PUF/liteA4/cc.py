import random

class CC:
    def __init__(self):
        self.ID = None
        self.Dtk = [random.randint(0, 100) for _ in range(5)]
    
    def receiveIdFromDrone(self, data):
        Dtk = self.sendDtkToDrone()
        Data = self.sendIdToGk(data)
        return [Dtk, Data]
        

        # self.drone.receiveDtkFromCC(self.Dtk)
        # self.gz.receiveIdFromCC(data, self.Dtk)

    def sendDtkToDrone(self):
        return self.Dtk
    
    def sendIdToGk(self, d):
        return d

