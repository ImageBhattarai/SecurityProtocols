from pkg import PKG
from node import Node
import time

iterations = 20
total_time = 0
IOD_devices = 25

for iteration in range(iterations):
    start_time = time.time()

    pkg = PKG()
    public_params = pkg.setup(m=4, alpha=2)

    for i in range(IOD_devices):
        n1 = Node(f"N1_{i+1}")
        n2 = Node(f"N2_{i+1}")

        # Private key extraction
        n1_request = n1.request_private_key()
        n2_request = n2.request_private_key()

        n1_response = pkg.extract_private_key(n1_request)
        n2_response = pkg.extract_private_key(n2_request)

        n1_result = n1.receive_private_key(n1_response)
        n2_result = n2.receive_private_key(n2_response)

        n1.set_public_params(public_params)
        n2.set_public_params(public_params)

        # Session key generation steps 1-2 at N1
        session_msg_1 = n1.create_session_message_step_1_2(alpha=2)
        if session_msg_1.get("status") != "ok":
            print(f"Pair {i+1}: Step 1-2 failed")
            continue

        # Session key generation steps 3-5 at N2
        session_msg_2 = n2.process_session_message_step_3_4_5(
            session_msg_1,
            initiator_id=n1.ID,
            alpha=2
        )

        # Step 6 at N2
        session_key_n2 = n2.compute_session_key_step_6(
            session_msg_1,
            initiator_id=n1.ID
        )

        # Steps 7-8 at N1
        session_key_n1 = n1.process_session_message_step_7_8(
            session_msg_2,
            responder_id=n2.ID
        )

        print(f"Pair {i+1}: Key exchange complete")

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    print(f"Iteration {iteration + 1} execution time: {iteration_time * 1000:.3f} ms")

print(f"Total execution time: {total_time * 1000:.3f} ms")
print(f"Average execution time: {(total_time / iterations) * 1000:.3f} ms")