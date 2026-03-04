import hashlib
import random
import os

class Drone:
    def __init__(self):
        self.ID = random.randint(0, 8000)
        # Challenges
        self.x = []
        # Sigma = (x1, x2, x3, alpha1, alpha2)
        self.sig = []
        self.key = 0


    def generate_ID(self):
        self.RID = random.randint(0, 10000)

    def generate_che(self):
        for _ in range(3):
            che = random.randint(0, 500000)
            while che == 0 or che in self.x:
                che = random.randint(0, 500000)
            self.x.append(che)
            
    def generate_res(self, challenges):
        responses = [challenge + 1 for challenge in challenges]
        return responses

    def sendM0(self, ID, response):
        return [self.ID, ID, response[0], response[1], response[2]]
    
    def sendM1(self, ID, che0, che1, che2):
        challenges = [che0, che1, che2]
        resp = self.generate_res(challenges)
        
        alpha_1 = resp[0] ^ resp[1]
        alpha_2 = resp[0] ^ resp[2]

        return self.ID, ID, alpha_1, alpha_2
    
    def receiveM1(self, alpha1, alpha2):
        sigma = self.x.copy()
        sigma.append(alpha1)
        sigma.append(alpha2)
        self.sig = sigma.copy()

    
    def sendMsg0(self, ID):
        Ni = random.randint(1, 10000)
        resp = self.generate_res(self.x)

        output = str(self.ID) + str(ID) + str(Ni) + str(resp[0]) + str(resp[1]) + str(resp[2])

        output_hash = hashlib.sha256(output.encode()).hexdigest()

        return [self.ID, ID, Ni, resp[0], resp[1], resp[2], output_hash]
    
    def sendMsg1(self, msg0, ID):
        challenges = [msg0[3], msg0[4], msg0[5]]
        resp = self.generate_res(challenges)
        
        beta_1 = resp[0] ^ resp[1]
        self.beta_2 = resp[0] ^ resp[2]
    
        Nj = random.randint(1, 10000)

        comb_nonce = msg0[2] ^ Nj 
        first_hash = hashlib.sha256((str(beta_1) + str(comb_nonce)).encode()).hexdigest()

        second_hash = hashlib.sha256((first_hash + str(msg0[2]) + str(Nj)).encode()).hexdigest()

        resp = self.generate_res(self.x)

        output = str(self.ID) + str(ID) + str(msg0[2]) + str(Nj) + str(resp[0]) + str(resp[1]) + str(resp[2])

        output_hash = hashlib.sha256((output + second_hash).encode()).hexdigest()

        return [self.ID, ID, msg0[2], Nj, resp[0], resp[1], resp[2], second_hash, output_hash]
    

    def sendMsg2(self, msg1, ID):
        alpha_1 = self.sig[3]
        comb_nonce = msg1[2] ^ msg1[3] 
        first_hash = hashlib.sha256((str(alpha_1) + str(comb_nonce)).encode()).hexdigest()
        second_hash = hashlib.sha256((first_hash + str(msg1[2]) + str(msg1[3])).encode()).hexdigest()
        
        if (second_hash != msg1[7]):
            exit()
        else:
            print("Drone ID ", self.ID, " authenticated")
            challenges = [msg1[4], msg1[5], msg1[6]]
            resp = self.generate_res(challenges)

            self.beta_1_j = resp[0] ^ resp[1]
            self.beta_2_j = resp[0] ^ resp[2]

            first_hash = hashlib.sha256((str(self.beta_1_j) + str(comb_nonce)).encode()).hexdigest()
            second_hash = hashlib.sha256((first_hash + str(msg1[2]) + str(msg1[3])).encode()).hexdigest()

            output = str(self.ID) + str(ID) + str(msg1[2]) + str(msg1[3])

            output_hash = hashlib.sha256((output + second_hash).encode()).hexdigest()

        return [self.ID, ID, msg1[2], msg1[3], second_hash, output_hash]
    

    def sendMsg3(self, msg2, ID):
        alpha_1_j = self.sig[3]
        comb_nonce = msg2[2] ^ msg2[3] 
        first_hash = hashlib.sha256((str(alpha_1_j) + str(comb_nonce)).encode()).hexdigest()
        second_hash = hashlib.sha256((first_hash + str(msg2[2]) + str(msg2[3])).encode()).hexdigest()

        if (second_hash != msg2[4]):
            exit()
        else:
            print("Drone ID ", self.ID, " authenticated")
            # Generate key
            alpha_1_j_hashed = hashlib.sha256((str(alpha_1_j)).encode()).digest()

            K = os.urandom(len(alpha_1_j_hashed))
            self.key = K

            key_alpha_xor = bytes(a ^ b for a, b in zip(K, alpha_1_j_hashed))
            hash_one = hashlib.sha256((str(self.beta_2) + str(comb_nonce)).encode()).hexdigest()
            hash_two = hashlib.sha256((hash_one + str(msg2[2]) + str(msg2[3])).encode()).hexdigest()



            output = str(self.ID) + str(ID) + str(msg2[2]) + str(msg2[3]) + str(key_alpha_xor)

            output_hash = hashlib.sha256((output + hash_two).encode()).hexdigest()

        return [self.ID, ID, msg2[2], msg2[3], key_alpha_xor, hash_two, output_hash]
    


    def sendMsg4(self, msg3, ID):

        alpha_2_j = self.sig[4]
        comb_nonce = msg3[2] ^ msg3[3] 
        first_hash = hashlib.sha256((str(alpha_2_j) + str(comb_nonce)).encode()).hexdigest()
        second_hash = hashlib.sha256((first_hash + str(msg3[2]) + str(msg3[3])).encode()).hexdigest()

        if (second_hash != msg3[5]):
            exit()
        else:
            beta_1_j_hashed = hashlib.sha256((str(self.beta_1_j)).encode()).digest()
            K = bytes(a ^ b for a, b in zip(msg3[4], beta_1_j_hashed))
            
            alpha_2_j_hashed = hashlib.sha256((str(alpha_2_j)).encode()).digest()
            K_alpha2_xor = bytes(a ^ b for a, b in zip(K, alpha_2_j_hashed))
            K_alpha2_xor_hashed = hashlib.sha256((str(K_alpha2_xor) + str(msg3[2]) + str(msg3[3])).encode()).hexdigest()


            hash_one = hashlib.sha256((str(self.beta_2_j) + str(comb_nonce)).encode()).hexdigest()
            hash_two = hashlib.sha256((hash_one + str(msg3[2]) + str(msg3[3])).encode()).hexdigest()

            output = str(self.ID) + str(ID) + str(msg3[2]) + str(msg3[3]) + str(K_alpha2_xor_hashed)

            output_hash = hashlib.sha256((output + hash_two).encode()).hexdigest()

        return [self.ID, ID, msg3[2], msg3[3], K_alpha2_xor_hashed, hash_two, output_hash]


    
    def receiveMsg4(self, msg4):
        lhs = msg4[5]
        alpha_2_j = self.sig[4]
        comb_nonce = msg4[2] ^ msg4[3]
        hash_one = hashlib.sha256((str(alpha_2_j) + str(comb_nonce)).encode()).hexdigest()
        rhs = hashlib.sha256((hash_one + str(msg4[2]) + str(msg4[3])).encode()).hexdigest()

        lhs_two = msg4[4]

        beta_2_j_hashed = hashlib.sha256((str(self.beta_2)).encode()).digest()
        key_beta_xor = bytes(a ^ b for a, b in zip(self.key, beta_2_j_hashed))

        rhs_two = hashlib.sha256((str(key_beta_xor) + str(msg4[2]) + str(msg4[3])).encode()).hexdigest()

        if (lhs != rhs) and (lhs_two != rhs_two):
            exit()



    def register(self):
        self.generate_ID()
        self.generate_che()
        responses = self.generate_res(self.x)
        return responses



class Dronej(Drone):
    def generate_res(self, challenges):
        responses = [challenge + 2 for challenge in challenges]
        return responses

