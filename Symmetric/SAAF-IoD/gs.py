import time
import random
import secrets
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import base64


class GS:
    def __init__(self):
        self.GID = None   
        self.GSK = None
        self.DSK = None
        self.SID = None
        self.DP1 = None
        self.SID_1 = None


    def generate_GID(self):
        current_time = int(time.time())
        self.GID = random.randint(0, current_time)
    
    def generate_GSK(self):
        self.GSK = secrets.token_hex(32)

    def register(self):
        self.generate_GID()
        self.generate_GSK()

    def getDSK(self,SID, DSK, DP1, SID_1):
        self.SID = SID
        self.DSK = DSK
        self.DP1 = DP1
        self.SID_1 = SID_1

    def getSP1(self,SP1, SP11):
        R1 = random.randint(1, 50000)
        SP_11 = hashlib.sha256((str(SP11) + str(SP1) + str(R1)).encode()).hexdigest()
        SP_11_int = int(SP_11, 16)
        T_GSK_SP11 = self.compute_T_value(SP11, int(self.GSK, 16))
        T_DSK_SP11 = self.compute_T_value(SP11, int(self.DSK, 16))


        return T_GSK_SP11, self.SID, T_DSK_SP11, self.GID
    
    def format_key_for_aes(self, raw_key):
        hashed_key = hashlib.sha256(str(raw_key).encode()).digest()  # This will give a 256-bit (32 bytes) key
        return hashed_key

    def encrypt(self, plain_text, raw_key):
        key = self.format_key_for_aes(raw_key)
        cipher = AES.new(key, AES.MODE_CBC)
        ct_bytes = cipher.encrypt(pad(plain_text.encode(), AES.block_size))
        return cipher.iv + ct_bytes

    def decrypt(self, cipher_text, raw_key):
        key = self.format_key_for_aes(raw_key)
        iv = cipher_text[:16]
        ct = cipher_text[16:]
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        return unpad(cipher.decrypt(ct), AES.block_size).decode()



    def DAP3(self, Me1):
        tre = int(time.time())
        time_threshold = 60 # 1minute 
        tc1 = Me1[0]
        ct2 = Me1[1]
        T_Ra_Sp11 = Me1[3]
        Vp2 = Me1[2]
        
        if (tc1 - tre) > time_threshold:
            print(f"Message not fresh")
            exit()
        
        S_4 = self.compute_T_value(T_Ra_Sp11, int(self.GSK,16))

        
        # CT2 = (SID, Ct1)
        CT2 = self.decrypt(ct2, S_4)
 
        Ct1 = CT2[len(str(self.SID)): len(CT2)]
        
        Vp2_p = hashlib.sha256((str(tc1) + str(T_Ra_Sp11) + str(Ct1) + str(ct2)).encode()).hexdigest()  
        
        if(Vp2_p != Vp2):
            print(f"Values of Vp2 don't match! Message Me1 not authentic")
            exit()
        
        # SID_j = SID_j+1
        SID_j = hashlib.sha256((str(self.SID)).encode()).hexdigest() 

        if(SID_j != self.SID_1):
            print(f"Value of SID not found")
            exit()
        
        tc2 = int(time.time())

        #Vp3
        Vp3 = hashlib.sha256((str(tc2) + str(Ct1) + str(self.SID) + str(self.DP1) + str(T_Ra_Sp11)).encode()).hexdigest()    

        #Construct message Me2
        Me2 = [tc2, Ct1, Vp3, T_Ra_Sp11]

        return Me2


    
    def logistic_map(self, x, r):
        """Computes the next value of the logistic map for a given x and r."""
        return r * x * (1 - x)

    def compute_T_value(self, input_value, secret_token):
        r = 3.8    
        return self.chaotic_map(input_value, r, secret_token)

    # def chaotic_map(self, input_value, r, secret_token):
    #     MAX_256_BIT_INT = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
    #     """Generic chaotic map function parameterized by r and mixed with a secret token."""
    #     mixed_value = input_value ^ secret_token  # Mixing input with secret token using XOR
    #     x = mixed_value / MAX_256_BIT_INT  # Normalize mixed value to be between 0 and 1
    #     chaotic_value = self.logistic_map(x, r)
    #     return self.normalize_logistic_map_value(chaotic_value)

    def chaotic_map(self, input_value, r, secret_token):
        MAX_256_BIT_INT = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
        MAX_50K = 50000
        
        """Generic chaotic map function parameterized by r and mixed with a secret token."""
        mixed_value = input_value ^ secret_token  # Mixing input with secret token using XOR

        # Check the magnitude of the secret_token to determine its likely format
        if secret_token > MAX_50K:  # This is probably in the format of self.GSK or self.DSK (when converted to int)
            x = mixed_value / MAX_256_BIT_INT  # Normalize mixed value to be between 0 and 1
            x = 0.618
        else:  # This is in the format of random.randint(1, 50000)
            x = mixed_value / MAX_50K
            x = 0.618
        
        chaotic_value = self.logistic_map(x, r)
        return self.normalize_logistic_map_value(chaotic_value)


    def normalize_logistic_map_value(self,value, min_val=1, max_val=50000):
        """Normalizes the logistic map value to fall within [min_val, max_val]."""
        return int(min_val + (max_val - min_val) * value)
    


