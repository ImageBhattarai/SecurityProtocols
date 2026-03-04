import time
import hashlib
import random

class Drone:
    def __init__(self):
        self.RID = None
        self.PID = None
        self.che = None
        self.Id_store = []
        self.GID = None
        self.Dtk = []
        self.dtx = None

    def generate_RID(self):
        current_time = int(time.time())
        self.RID = random.randint(0, current_time)
        
    def generate_che(self):
        self.che = random.randint(0, self.RID)
        
    def generate_res(self):
        self.res = self.che + 1
        
    def generate_PID(self):
        self.PID = hashlib.sha256((str(self.RID) + str(self.res)).encode()).hexdigest()

    def sendIdToCC(self):
         send = [self.RID, self.PID, self.che, self.res]
         return send
    
    def getGID(self, GID):
        self.GID = GID
    
    def receiveDtkFromCC(self, Dtk):
        ID_dict = {
            'RID': self.RID,
            'che': self.che,
            'Dtk': Dtk
        }
        # Drone stores RID, che, DTK 
        self.Id_store.append(ID_dict)
        self.Dtk += Dtk

    def sendMsgOne(self):
        tj = int(time.time())

        self.dtx = random.choice(self.Dtk)
        self.res = self.che + 1
        PID = hashlib.sha256((str(self.RID) + str(self.res)).encode()).hexdigest()

        self.Rtj = random.randint(0, tj)
        
        # Message M1a
        hash_val_1a = hashlib.sha256((str(self.GID) + str(tj) + str(self.RID) + str(self.res)).encode()).hexdigest()
        hash_int_1a = int(hash_val_1a, 16)

        m1a = self.Rtj ^ hash_int_1a

        # Message M1b
        hash_val_1b = hashlib.sha256((str(self.GID) + str(tj) + str(self.RID) + str(self.res) + str(self.Rtj)).encode()).hexdigest()
        hash_int_1b = int(hash_val_1b, 16)

        m1b = self.dtx ^ hash_int_1b

        # Message M1c
        hash_val_1c = hashlib.sha256((str(self.GID) + str(tj) + str(self.RID) + str(self.res) + str(self.Rtj) + str(self.dtx)).encode()).hexdigest()
        hash_int_1c = int(hash_val_1c, 16)
        m1c = hash_int_1c

        return [self.GID, tj, PID, m1a, m1b, m1c]
    

    def receiveMsgTwo(self, M2):
        tp = M2[1]
        tu = int(time.time())
        time_threshold = 60 # 1minute 
        m2a_p = M2[3]
        m2b_p = M2[4]

        if (tu - tp) > time_threshold:
            exit()
        else:
            
            #s'tp
            hash_val_2a_p = hashlib.sha256((str(self.RID) + str(self.res) + str(self.Rtj) + str(tp) + str(self.GID)).encode()).hexdigest()
            hash_int_2a_p = int(hash_val_2a_p, 16) 
            stp_p = m2a_p ^ hash_int_2a_p

            #m'2b

            hash_val_2b_p = hashlib.sha256((str(self.RID) + str(self.res) + str(self.Rtj) + str(tp) + str(self.GID) + str(stp_p)).encode()).hexdigest()
            hash_int_2b_p = int(hash_val_2b_p, 16) 
            m2b_p_val = hash_int_2b_p

            if (m2b_p != m2b_p_val):
                exit()
            else:
                Stu = random.randint(0, tu)

                # Che_tu, Res_tu, PID_tu
                che_tu = hashlib.sha256((str(Stu) + str(stp_p)).encode()).hexdigest()
                che_tu_int = int(che_tu, 16)
                
                res_tu = che_tu_int + 1
                PID_tu = hashlib.sha256((str(self.RID) + str(res_tu)).encode()).hexdigest()

                # Message M3a
                hash_val_3a = hashlib.sha256((str(self.GID) + str(tu) + str(self.RID) + str(self.res)).encode()).hexdigest()
                hash_int_3a = int(hash_val_3a, 16)
                m3a = Stu ^ hash_int_3a

                # Message M3b
                hash_val_3b = hashlib.sha256((str(self.GID) + str(tu) + str(self.RID) + str(self.res) + str(Stu)).encode()).hexdigest()
                hash_int_3b = int(hash_val_3b, 16)
                m3b = che_tu_int ^ hash_int_3b

                # Message M3c
                hash_val_3c = hashlib.sha256((str(self.GID) + str(tu) + str(self.RID) + str(self.res) + str(Stu) + str(che_tu_int)).encode()).hexdigest()
                hash_int_3c = int(hash_val_3c, 16)
                m3c = res_tu ^ hash_int_3c

                # Message M3d
                hash_val_3d = hashlib.sha256((str(self.GID) + str(tu) + str(self.RID) + str(self.res) + str(Stu) + str(che_tu_int) + str(res_tu) + str(PID_tu)).encode()).hexdigest()
                hash_int_3d = int(hash_val_3d, 16)
                m3d = hash_int_3d

                #Update challenge CRP
                self.che = che_tu_int
                
                #Session key
                Stu_hash = hashlib.sha256(str(Stu).encode()).hexdigest()
                Stu_int = int(Stu_hash, 16)

                stp_hash = hashlib.sha256(str(stp_p).encode()).hexdigest()
                stp_int = int(stp_hash, 16)

                res_tu_hash = hashlib.sha256(str(res_tu).encode()).hexdigest()
                res_tu_int = int(res_tu_hash, 16)

                dtx_hash = hashlib.sha256(str(self.dtx).encode()).hexdigest()
                dtx_int = int(dtx_hash, 16)

                SK = Stu_int ^ stp_int ^ res_tu_int ^ dtx_int
        

        return [self.GID, tu, self.PID, m3a, m3b, m3c, m3d]


        
    def register(self):
        self.generate_RID()
        self.generate_che()
        self.generate_res()
        self.generate_PID()


