# driver.py

from registration_authority import RegistrationAuthority
from fog_server import FogServer
from cloud_server import CloudServer
from gateway import Gateway
from iot_device import IoTDevice
from user import User
import time


iterations = 5
total_time = 0
iot_devices = 25

password = "password123"


for iteration in range(iterations):

    tra = RegistrationAuthority()
    public_params = tra.get_public_params()

    fog_server = FogServer(
        IDfs="FS_001",
        public_params=public_params
    )

    fs_registration_request = fog_server.create_registration_request()
    fs_registration_response = tra.register_fog_server(
        fs_registration_request
    )
    fog_server.receive_registration_response(
        fs_registration_response
    )

    cloud_server = CloudServer(
        IDcs="CS_001",
        public_params=public_params
    )

    cs_registration_request = cloud_server.create_registration_request()
    cs_registration_response = tra.register_cloud_server(
        cs_registration_request
    )
    cloud_server.receive_registration_response(
        cs_registration_response
    )

    gateway = Gateway(
        IDgw="GW_001"
    )

    gw_registration_request = gateway.create_registration_request()
    gw_registration_response = tra.register_gateway(
        gw_registration_request
    )
    gateway.receive_registration_response(
        gw_registration_response
    )

    devices = [
        IoTDevice(
            IDd=f"DEVICE_{i + 1:03}"
        )
        for i in range(iot_devices)
    ]

    users = [
        User(
            IDu=f"USER_{i + 1:03}",
            PWu=password,
            public_params=public_params
        )
        for i in range(iot_devices)
    ]

    # Device registration
    for device in devices:
        device_registration_request = (
            device.create_registration_request()
        )

        device_registration_response = (
            gateway.register_device(
                device_registration_request
            )
        )

        device.receive_registration_response(
            device_registration_response
        )

    # User registration
    for user in users:
        user_registration_request = (
            user.create_registration_request()
        )

        user_registration_response = (
            tra.register_user(
                user_registration_request
            )
        )

        user.receive_registration_response(
            user_registration_response
        )

    start_time = time.time()
    # Login + mutual authentication
    for i, user in enumerate(users):
        device = devices[i]

        login_request = user.create_login_request(
            IDu_input=user.IDu,
            PWu_input=password,
            IDd=device.IDd
        )

        fog_response = (
            fog_server.process_login_request(
                login_request=login_request,
                tra=tra,
                gateway=gateway
            )
        )

        gateway_response = (
            gateway.process_fog_message(
                fog_response=fog_response,
                tra=tra,
                device=device
            )
        )

        device_response = (
            device.process_gateway_message(
                gateway_response=gateway_response,
                public_params=public_params
            )
        )

        gateway_final_response = (
            gateway.process_device_message(
                device_response=device_response,
                fog_response=fog_response,
                device=device
            )
        )

        fog_final_response = (
            fog_server.process_gateway_response(
                gateway_response=gateway_final_response,
                login_request=login_request,
                user=user
            )
        )

        user_session_key = user.process_fog_final_response(
            fog_final_response=fog_final_response,
            login_request=login_request
        )

        if user_session_key != device.session_key:
            raise ValueError(
                f"Session key mismatch for {user.IDu} and {device.IDd}"
            )

    end_time = time.time()
    iteration_time = end_time - start_time
    total_time += iteration_time

    print(f"Iteration {iteration + 1}: {iteration_time:.6f} seconds")


print("\n=== Final Result ===")
print(f"IoT devices per iteration: {iot_devices}")
print(f"Users per iteration: {iot_devices}")
print(f"Iterations: {iterations}")
print(f"Total execution time: {total_time:.6f} seconds")