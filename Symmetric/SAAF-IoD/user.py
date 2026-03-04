import time
import random
import secrets
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

class User:
    def __init__(self):
        self.ID = None   
        self.PSW = None
        self.store = {}


    def generate_ID(self):
        current_time = int(time.time())
        self.ID = random.randint(0, current_time)
    
    def generate_PSW(self):
        self.GSK = secrets.token_hex(32)

    # Fuzzy generator
    def gen(self, bio):
        response_bin = bin(bio)[2:]
        bio_k = response_bin[:len(response_bin)//2]
        hed = response_bin[len(response_bin)//2:]

        # Convert binary strings to integer
        bio_k_int = int(bio_k, 2)
        hed_int = int(hed, 2)

        return bio_k_int, hed_int
    
    def rep(self, response, beta):
        response_bin = bin(response)[2:]
        
        # Calculate the length for alpha's binary representation
        bio_k = len(response_bin) // 2

        # Extract alpha's binary representation from the response
        bio_bin = response_bin[:bio_k]

        # Convert alpha's binary representation to an integer
        bio_k_int = int(bio_bin, 2)

        return bio_k_int


    def computeEnroll(self):
        self.bio = random.randint(0, self.ID)
        bio_k, self.hed = self.gen(self.bio)

        # Calculate SP1
        SP1 = hashlib.sha256((str(bio_k) + str(self.ID) + str(self.PSW)).encode()).hexdigest()

        return SP1
    
    # def encrypt(self, data):
    #     cipher = AES.new(self.key, AES.MODE_CBC)
    #     ct_bytes = cipher.encrypt(pad(data.encode(), AES.block_size))
    #     return cipher.iv + ct_bytes

    # def decrypt(self, encrypted_data):
    #     iv = encrypted_data[:16]
    #     ct = encrypted_data[16:]
    #     cipher = AES.new(self.key, AES.MODE_CBC, iv=iv)
    #     return unpad(cipher.decrypt(ct), AES.block_size).decode()

    # Ensure the key is of the correct length by hashing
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
    

    def uep2(self,T_GSK_SP11, SID, T_DSK_SP11, GID):
        PT1 = str(self.SP11) + str(SID) + str(self.ID)
        CT1 = self.encrypt(PT1, self.SP1)
        VP1 = hashlib.sha256((str(self.SP11) + str(SID) + str(self.ID) + str(self.SP1)).encode()).hexdigest()
        self.store[self.ID] = [CT1, VP1, self.hed, T_GSK_SP11, T_DSK_SP11 ]
        self.GID = GID



    def DAP1(self):
        bio_k = self.rep(self.bio, self.hed)
        SP1 = hashlib.sha256((str(bio_k) + str(self.ID) + str(self.PSW)).encode()).hexdigest()
        self.CT1 = self.store[self.ID][0]
        Vp1 = self.store[self.ID][1]

        PT1_p = self.decrypt(self.CT1, self.SP1)

        #Calculate Vp'
        Vp_p = hashlib.sha256((PT1_p + str(self.SP1)).encode()).hexdigest()

        if (Vp1 != Vp_p):
            print(f"Values of Vp1 and Vp' didn't match")
            exit()
        
        #Step DAP - 2
        Ra = random.randint(1, 50000)
        Rb = random.randint(1, 50000)
        Tc1 = int(time.time())

        T_Ra_SP11 = self.compute_T_value(self.SP11, Ra)

        #S2
        T_DSK_SP11 = self.store[self.ID][4]
        self.S_2 = self.compute_T_value(T_DSK_SP11, Ra)

        self.Q1 = hashlib.sha256((str(self.S_2)+ str(Rb) + str(self.SP11)).encode()).hexdigest()
        
        #S3
        T_GSK_SP11 = self.store[self.ID][3]
        S_3 = self.compute_T_value(T_GSK_SP11, Ra)
        
        SID = PT1_p[len(str(self.SP11)): (len(PT1_p) - len(str(self.ID)))]

        CT2_input = SID + str(self.CT1)
        CT2 = self.encrypt(CT2_input, S_3)
        
        Vp2 = hashlib.sha256((str(Tc1) + str(T_Ra_SP11) + str(self.CT1) + str(CT2)).encode()).hexdigest()
        

        Me1 = [Tc1, CT2, Vp2, T_Ra_SP11]

        return Me1

    def DAP5(self, Me3):
        tre = int(time.time())
        time_threshold = 60 # 1minute 
        tc3 = Me3[0]
        ct3 = Me3[1]
        Vp4 = Me3[2]
        
        if (tc3 - tre) > time_threshold:
            print(f"Message not fresh")
            exit()
        
        # CT3 = (SID^Rc^GID)
        CT3 = self.decrypt(ct3, self.S_2)
        q1 = Me3[3]
        SK = hashlib.sha256((str(self.S_2) + str(q1) + str(CT3) + str(tc3)).encode()).hexdigest() 


        Vp4_p = hashlib.sha256((str(tc3) + str(q1) + str(CT3) + str(SK)).encode()).hexdigest()   

        if (Vp4_p != Vp4):
            print(f"Values of Vp4 didn't match")
            exit()


    def register(self):
        self.generate_ID()
        self.generate_PSW()
        self.SP1 = self.computeEnroll()
        self.SP11 = random.randint(1, 50000)
        return self.SP1, self.SP11

    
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


