# driver.py
import time

from third_party_server import ThirdPartyServer
from alice import Alice
from bob import Bob
from crypto_utils import derive_session_key

# ---------------- CONFIG ---------------- #
device_pairs = 50    
iterations   = 200   
n_bits       = 64  
m_bits       = 128 
# ---------------------------------------- #

total_time = 0.0

for it in range(iterations):
    start_time = time.time()

    server = ThirdPartyServer()

    # run multiple independent sessions per iteration
    for d in range(device_pairs):
        # 1) Registration / bootstrapping
        bundle = server.register(id_alice=f"Alice_{d}", id_bob=f"Bob_{d}", n_bits=n_bits)

        alice = Alice(id_a=bundle.id_alice, n1=bundle.n1, n2=bundle.n2, ip="192.168.4.10")
        bob   = Bob(id_b=bundle.id_bob,   n1=bundle.n1, n2=bundle.n2, ip="192.168.1.10")

        # 2) Bob -> Alice: ID_B (assumed valid)

        # 3) Alice generates NA, computes RA, sends to Bob
        RA, NA = alice.compute_ra(na_bits=n_bits)

        # 4) Bob generates NB, computes RB, sends to Alice
        RB, NB = bob.compute_rb(nb_bits=n_bits)

        # 5) Extract NB / NA from RB / RA
        NB_ex = alice.extract_nb_from_rb(RB)
        NA_ex = bob.extract_na_from_ra(RA)

        # 6) Derive KS
        ks_alice = derive_session_key(NA, NB_ex, m_bits=m_bits)
        ks_bob   = derive_session_key(NA_ex, NB, m_bits=m_bits)

        if ks_alice != ks_bob:
            raise RuntimeError(f"Key mismatch on pair {d}: {ks_alice} != {ks_bob}")

        # 7) Authentication via HMAC (Eq. 6)
        hmac_a = alice.make_hmac(NA, ks_alice)
        hmac_b = bob.make_hmac(NB, ks_bob)

        # Verify both directions (more realistic than the earlier “bob self-check”)
        alice_ok = alice.verify_hmac(peer_ip=bob.ip, peer_n=NB_ex, ks=ks_alice, peer_hmac=hmac_b)
        bob_ok   = bob.verify_hmac(peer_ip=alice.ip, peer_n=NA_ex, ks=ks_bob, peer_hmac=hmac_a)

        if not (alice_ok and bob_ok):
            raise RuntimeError(f"HMAC auth failed on pair {d}: alice_ok={alice_ok}, bob_ok={bob_ok}")

    end_time = time.time()
    iter_time = end_time - start_time
    total_time += iter_time

    print(f"Iteration {it + 1}/{iterations} execution time: {iter_time * 1000:.3f} ms")

print("\n========== SUMMARY ==========")
print(f"Total execution time   : {total_time * 1000:.3f} ms")
print(f"Average execution time : {(total_time / iterations) * 1000:.3f} ms")
print("=============================")
