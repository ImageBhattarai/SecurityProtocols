from gcs import GCS
from group_uav import GroupUAV
from complemental_uav import ComplementalUAV
import time


iterations = 25
total_time = 0
IOD_devices = 50


for it in range(iterations):
    start_time = time.time()

    gcs = GCS()
    public_params = gcs.get_public_parameters()

    uav_list = [
        GroupUAV(f"uav_{i+1}", public_params)
        for i in range(IOD_devices)
    ]

    group_reg_msgs = []

    for uav in uav_list:
        msg = uav.generate_registration_request()
        group_reg_msgs.append(msg)

    gcs_responses = gcs.process_group_uav_registrations(group_reg_msgs)

    for uav in uav_list:
        uav.receive_registration_response(gcs_responses[uav.ID_i])


    comp_uav = ComplementalUAV("comp_uav_001", public_params)

    comp_reg_msg = comp_uav.generate_registration_request()

    comp_response = gcs.process_complemental_uav_registration(comp_reg_msg)

    comp_uav.receive_registration_response(comp_response)


    M_B = comp_uav.generate_authentication_request()

    group_auth_responses = []

    for uav in uav_list:
        response = uav.process_authentication_request(M_B)
        group_auth_responses.append(response)

    batch_result = comp_uav.process_group_responses(group_auth_responses)

    end_time = time.time()
    elapsed_time = end_time - start_time
    total_time += elapsed_time

    print(f"Iteration {it + 1} execution time: {elapsed_time * 1000:.3f} ms")
    print(f"Batch authentication result: {batch_result}")


print(f"Total execution time: {total_time * 1000:.3f} ms")
print(f"Average execution time: {(total_time / iterations) * 1000:.3f} ms")