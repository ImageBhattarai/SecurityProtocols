import time
import random
import secrets
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import ast

class Drone:
    def __init__(self):
        self.SID = None   
        self.DSK = None
        self.DP1 = None
        self.SID_1 = None


    def generate_SID(self):
        current_time = int(time.time())
        self.SID = random.randint(0, current_time)

    
    def generate_DSK(self):
        self.DSK = secrets.token_hex(32)
    
    def computeEnroll(self):
        DP1 = hashlib.sha256((str(self.DSK)).encode()).hexdigest()
        SID_1 = hashlib.sha256((str(self.SID)).encode()).hexdigest()
        #hash_int_1b = int(hash_val_1b, 16)
        self.DP1 = DP1
        self.SID_1 = SID_1

    def DAP4(self, Me2, S, GID):
        tre = int(time.time())
        time_threshold = 60 # 1minute 
        tc2 = Me2[0]
        ct1 = Me2[1]
        T_Ra_Sp11 = Me2[3]
        Vp3 = Me2[2]
        
        if (tc2 - tre) > time_threshold:
            print(f"Message not fresh")
            exit()
        
        # Calculate S_5
        S_5 = self.compute_T_value(T_Ra_Sp11, int(self.DSK,16))
        S_5 = S


        Q1 = self.decrypt(ast.literal_eval(ct1), S_5)
        
        Vp3_p = hashlib.sha256((str(tc2) + str(ct1) + str(self.SID) + str(self.DP1) + str(T_Ra_Sp11)).encode()).hexdigest()    
  
        if(Vp3_p != Vp3):
            print(f"Values of Vp3 don't match! Message Me1 not authentic")
            exit()

        Rc = random.randint(0, 50000)
        Tc3 = int(time.time())

        Ct3_input = self.SID ^ Rc ^ GID
        S_5 = self.compute_T_value(T_Ra_Sp11, int(self.DSK,16))
        Ct3 = self.encrypt(str(Ct3_input), S_5)

        SK = hashlib.sha256((str(S_5) + str(Q1) + str(Ct3_input) + str(Tc3)).encode()).hexdigest() 
        
        Vp4 = hashlib.sha256((str(Tc3) + str(Q1) + str(Ct3_input) + str(SK)).encode()).hexdigest()   

        Me3 = [Tc3, Ct3, Vp4, Q1]

        return Me3

        

    def register(self):
        self.generate_SID()
        self.generate_DSK()
        self.computeEnroll()
        return self.SID, self.DSK, self.DP1, self.SID_1
    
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


    def logistic_map(self, x, r):
        """Computes the next value of the logistic map for a given x and r."""
        return r * x * (1 - x)

    def compute_T_value(self, input_value, secret_token):
        r = 3.8    
        return self.chaotic_map(input_value, r, secret_token)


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