from registration_authority import RegistrationAuthority
from user import User
from obu import OBU
from rsu import RSU
import time

iterations = 25
total_time = 0
IOD_devices = 50

for it in range(iterations):
    start_time = time.time()

    for i in range(IOD_devices):
        ra = RegistrationAuthority()
        public_params = ra.get_public_parameters()

        user = User("user001", "pass123", public_params)
        obu = OBU(f"vehicle{i+1}", public_params)
        rsu = RSU("rsu001", public_params)

        # User registration
        user_reg_msg = user.generate_registration_request()
        ra_response = ra.process_user_registration(user_reg_msg)
        user.receive_registration_response(ra_response)
        user.finalize_registration()
        ra.finalize_user_registration(user_reg_msg)

        # OBU registration
        obu_msg = obu.generate_registration_request()
        obu_response = ra.process_obu_registration(obu_msg)
        obu.receive_registration_response(obu_response)
        obu.finalize_registration()
        ra.finalize_obu_registration()

        # RSU registration
        rsu_msg = rsu.generate_registration_request()
        rsu_response = ra.process_rsu_registration(rsu_msg)
        rsu.receive_registration_response(rsu_response)
        rsu_to_obu_msg = rsu.finalize_registration()
        obu.store_rsu_value(rsu_to_obu_msg)

        # Login
        user_to_obu_msg = user.generate_login_request("user001", "pass123")
        obu.process_user_login(user_to_obu_msg)

        # Mutual authentication
        obu_to_rsu_msg = obu.generate_authentication_message(rsu.ID_R)
        rsu_to_obu_msg = rsu.process_obu_authentication(obu_to_rsu_msg, obu)
        obu_result = obu.process_rsu_authentication(rsu_to_obu_msg, rsu)

    end_time = time.time()
    total_time += (end_time - start_time)
    print(f"Iteration {it+1} execution time: {(end_time-start_time)*1000:.3f} ms")

print(f"Total execution time: {total_time * 1000:.3f} ms")
print(f"Average execution time: {(total_time/iterations)*1000:.3f} ms")