from ground_station import GroundStation
from drone import Drone
from aggregation_drone import AggregationDrone
import time

iterations = 5
total_time = 0
IOD_devices = 50

for it in range(iterations):
    start_time = time.time()

    gs = GroundStation()
    public_params = gs.get_public_parameters()

    # Create ordinary drones
    drones = [Drone(f"drone_{i+1}", public_params) for i in range(IOD_devices)]

    # Create one aggregation drone
    agg_drone = Drone("drone_agg", public_params)


    for drone in drones:
        reg_msg = drone.generate_registration_request()
        gs_response = gs.register_drone(
            reg_msg["drone_id"],
            reg_msg["che_i"],
            reg_msg["res_i"]
        )
        drone.receive_public_key(gs_response)

    agg_reg_msg = agg_drone.generate_registration_request()
    agg_gs_response = gs.register_drone(
        agg_reg_msg["drone_id"],
        agg_reg_msg["che_i"],
        agg_reg_msg["res_i"]
    )
    agg_drone.receive_public_key(agg_gs_response)


    dreq = gs.generate_data_request()

    for drone in drones:
        drone.verify_data_request(dreq)

    agg_drone.verify_data_request(dreq)

    other_dreps = []

    for i, drone in enumerate(drones):
        drep = drone.generate_data_response(f"sample_sensor_data_{i+1}")
        other_dreps.append(drep)

    own_drep = agg_drone.generate_data_response("aggregation_drone_data")


    aggregator = AggregationDrone("agg_node", public_params)

    agg_result = aggregator.verify_and_aggregate(
        other_dreps=other_dreps,
        own_drep=own_drep,
        gs=gs,
        dreq=dreq
    )

    gs_result = gs.verify_aggregated_response(agg_result, dreq)

    end_time = time.time()
    total_time += (end_time - start_time)

    print(f"Iteration {it + 1} execution time: {(end_time - start_time) * 1000:.3f} ms")
    print(f"Ground station verification result: {gs_result}")

print(f"Total execution time: {total_time * 1000:.3f} ms")
print(f"Average execution time: {(total_time / iterations) * 1000:.3f} ms")