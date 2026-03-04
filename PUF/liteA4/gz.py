import random
import hashlib
import time

class Gz:
    def __init__(self):
        self.GID = random.randint(0, 5000)
        self.Id_store = []
        self.drone_RID = None
        self.drone_PID = None
        self.drone_che = None
        self.drone_res = None
        self.drone_Dtk = []

    def sendGID(self):
        return self.GID

    def receiveIdFromCC(self, data, Dtk):
        self.drone_RID = data[0]
        self.drone_PID = data[1]
        self.drone_che = data[2]
        self.drone_res = data[3]
        self.drone_Dtk += Dtk
        ID_dict = {
            'RID': data[0],
            'PID': data[1],
            'che': data[2],
            'res': data[3],
            'Dtk': Dtk
        }
        # Ground station stores RID, PID, che, res, Dtk 
        self.Id_store.append(ID_dict)

    def receiveMsgOne(self, M1):
        tj = M1[1]
        tp = int(time.time())
        time_threshold = 60 # 1minute 
        m1a_p = M1[3]
        m1b_p = M1[4]
        m1c_p = M1[5]

        if (tp - tj) > time_threshold:
            exit()
        else:
            
            hash_val_1a_p = hashlib.sha256((str(self.GID) + str(tj) + str(self.drone_RID) + str(self.drone_res)).encode()).hexdigest()
            hash_int_1a_p = int(hash_val_1a_p, 16)
            rtj_p = m1a_p ^ hash_int_1a_p

            #dtx'
            hash_val_1b_p = hashlib.sha256((str(self.GID) + str(tj) + str(self.drone_RID) + str(self.drone_res) + str(rtj_p)).encode()).hexdigest()
            hash_int_1b_p = int(hash_val_1b_p, 16)
            self.dtx_p = m1b_p ^ hash_int_1b_p

            #m1c'
            hash_val_1c_p = hashlib.sha256((str(self.GID) + str(tj) + str(self.drone_RID) + str(self.drone_res) + str(rtj_p) + str(self.dtx_p)).encode()).hexdigest()

            hash_int_1c_p = int(hash_val_1c_p, 16)
            m1c_p_val = hash_int_1c_p

            if (m1c_p != m1c_p_val):
                exit()
            else:
                self.stp = random.randint(0, tp)

                # Message M2a
                hash_val_2a = hashlib.sha256((str(self.drone_RID) + str(self.drone_res) + str(rtj_p) + str(tp) + str(self.GID)).encode()).hexdigest()
                hash_int_2a = int(hash_val_2a, 16)

                m2a = self.stp ^ hash_int_2a

                # Message M2b
                hash_val_2b = hashlib.sha256((str(self.drone_RID) + str(self.drone_res) + str(rtj_p) + str(tp) + str(self.GID) + str(self.stp)).encode()).hexdigest()
                hash_int_2b = int(hash_val_2b, 16)

                m2b = hash_int_2b


        
        return [self.drone_PID, tp, self.GID, m2a, m2b]
    


    def receiveMsgThree(self, M3):
        tu = M3[1]
        tcurrent = int(time.time())
        time_threshold = 60 # 1minute 
        m3a_p = M3[3]
        m3b_p = M3[4]
        m3c_p = M3[5]
        m3d_p = M3[6]

        if (tcurrent - tu) > time_threshold:
            exit()
        else:
            #s'tu
            hash_val_3a_p = hashlib.sha256((str(self.GID) + str(tu) + str(self.drone_RID) + str(self.drone_res)).encode()).hexdigest()
            hash_int_3a_p = int(hash_val_3a_p, 16)
            stu_p = m3a_p ^ hash_int_3a_p

            #che'tu
            hash_val_3b_p = hashlib.sha256((str(self.GID) + str(tu) + str(self.drone_RID) + str(self.drone_res) + str(stu_p)).encode()).hexdigest()
            hash_int_3b_p = int(hash_val_3b_p, 16)
            che_tu_p = m3b_p ^ hash_int_3b_p

            #res'tu
            hash_val_3c_p = hashlib.sha256((str(self.GID) + str(tu) + str(self.drone_RID) + str(self.drone_res) + str(stu_p) + str(che_tu_p)).encode()).hexdigest()
            hash_int_3c_p = int(hash_val_3c_p, 16)
            res_tu_p = m3c_p ^ hash_int_3c_p

            #PID'_tu
            PID_tu_p = hashlib.sha256((str(self.drone_RID) + str(res_tu_p)).encode()).hexdigest()

            #m'3d
            hash_val_3d_p = hashlib.sha256((str(self.GID) + str(tu) + str(self.drone_RID) + str(self.drone_res) + str(stu_p) + str(che_tu_p) + str(res_tu_p) + str(PID_tu_p)).encode()).hexdigest()
            hash_int_3d_p = int(hash_val_3d_p, 16)
            m3d_p_val = hash_int_3d_p
            
            if (m3d_p != m3d_p_val):
                exit()
            else:
                # Update drone's PID, che_tu, res_tu
                self.drone_PID = PID_tu_p
                self.drone_che = che_tu_p
                self.drone_res = res_tu_p

                #Session key
                stp_hash = hashlib.sha256(str(self.stp).encode()).hexdigest()
                stp_int = int(stp_hash, 16)

                stu_hash_p = hashlib.sha256(str(stu_p).encode()).hexdigest()
                stu_int_p = int(stu_hash_p, 16)

                res_tu_hash_p = hashlib.sha256(str(res_tu_p).encode()).hexdigest()
                res_tu_int_p = int(res_tu_hash_p, 16)

                dtx_hash_p = hashlib.sha256(str(self.dtx_p).encode()).hexdigest()
                dtx_int_p = int(dtx_hash_p, 16)

                SK = stp_int ^ stu_int_p ^ res_tu_int_p ^ dtx_int_p
                
               
