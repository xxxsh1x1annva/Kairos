import asyncio
import time
import logging
from Kairos.crypto.polynomial import polynomials_over

from Kairos.distribute.random_beacon import RandomBeacon
from Kairos.util.misc import print_exception_callback
from test.test_GoSSamer_dpss import gen_vector
import uvloop
import numpy as np

# logger = logging.getLogger("benchmark_logger")
# # logger.setLevel(logging.ERROR)
# # Uncomment this when you want logs from this file.
# logger.setLevel(logging.INFO)

logger = logging.getLogger("benchmark_logger")
# logger.setLevel(logging.ERROR)
# Uncomment this when you want logs from this file.
logger.setLevel(logging.INFO)

console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter('%(message)s'))
logger.addHandler(console_handler)

# # Configure root logger
logging.basicConfig(
    level=logging.ERROR,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('debug.log'),
        logging.StreamHandler()
    ]
)

# Configure benchmark logger
logger = logging.getLogger("benchmark_logger")
logger.setLevel(logging.INFO)  # Set to DEBUG level

# Add console handler with custom format
# console_handler = logging.StreamHandler()
# console_handler.setFormatter(logging.Formatter('%(message)s'))
# logger.addHandler(console_handler)

# Add file handler for debug logs
# file_handler = logging.FileHandler('debug.log')
# file_handler.setFormatter(logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
# logger.addHandler(file_handler)



async def _run(peers, n, t, k, my_id, start_time, field, omega, dealer_id, batch_size, fault_flag): 
    from Kairos.protocol.adpss import Gossamer_dpss
    from pypairing import ZR, G1, blsmultiexp as multiexp, dotprod

    benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
    
    print(f"--"*50)
    print(f"GoSSamer-dpss Experiment with n:{n}, t:{t}, batch_size:{batch_size}")

    field = ZR
    
    t_prime = t
    n_prime = n
    d_prime = k

    # pad batch_size 
    batch_size = batch_size

    Poly = polynomials_over(field)


    curve_params = (ZR, G1, multiexp, dotprod)

    g = G1.hash(b'g')


    # offline shares gen
    polynomials = []
    for _ in range((batch_size+1)*(t+1)):
        polynomials.append(Poly([field(i) for i in range(t)]))
    
    shares = []
    for i in range(n):
        _shares = [_p(i + 1) for _p in polynomials]
        shares.append(_shares)


    old_committee, new_committee = {}, {}

    old_committee['ids'], old_committee['n'], old_committee['t'], old_committee['omega'] = list(range(n)), n, t, None
    new_committee['ids'], new_committee['n'], new_committee['t'], new_committee['omega'] = list(range(n, n+n_prime)), n_prime, t_prime, None
    ids = old_committee['ids'] + new_committee['ids']

    old_committee['beacon_dealer_id'] = 2*n+1
    new_committee['beacon_dealer_id'] = 2*n

    old_committee['matrix'] = gen_vector(old_committee['t'], old_committee['n'], field)
    new_committee['matrix'] = gen_vector(new_committee['t'], new_committee['n'], field)

    from adkg.ipc import ProcessProgramRunner
    async with ProcessProgramRunner(peers, 2*n+2, t, my_id) as runner:
        send, recv = runner.get_send_recv("GoSSamer-dpss")
        send_beacon, recv_beacon = runner.get_send_recv("GoSSamer-dpss-beacon")
        benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
        benchmark_logger.info(f"Start time: {(start_time)}, diff {(start_time-int(time.time()))}")
        print(fault_flag==True)

        beacon_old_task = None
        beacon_new_task = None

        if my_id == 2*n+1:
            with RandomBeacon(old_committee['t'], old_committee['ids'], send, recv, field) as beacon_old:
                beacon_old_task = asyncio.create_task(beacon_old.run())
                beacon_old_task.add_done_callback(print_exception_callback)
        elif my_id == 2*n:
            with RandomBeacon(new_committee['t'], new_committee['ids'], send, recv, field) as beacon_new:
                beacon_new_task = asyncio.create_task(beacon_new.run())
                beacon_new_task.add_done_callback(print_exception_callback)

        else:
            with Gossamer_dpss(old_committee, new_committee, my_id, send, recv, field, batch_size, curve_params, g, d_prime) as dpss:
                print(1)
                while True:
                    if time.time() > start_time:
                        break
                    time.sleep(0.1)
                
                begin_time = time.time()
                if my_id in old_committee['ids']:
                    dpss_task = asyncio.create_task(dpss.adpss(0, shares=shares[my_id]))
                    dpss_task.add_done_callback(print_exception_callback)
                elif my_id in new_committee['ids']:
                    dpss_task = asyncio.create_task(dpss.adpss(0))
                    dpss_task.add_done_callback(print_exception_callback)
                
                await dpss_task
                # await adkg.output_queue.get()
                if my_id in new_committee['ids']:
                    await dpss.output_queue.get()
                elif my_id in old_committee['ids']:
                    await dpss.output_signal.wait()
                end_time = time.time()
                acss_time = end_time-begin_time
                print(f"DPSS output time: {acss_time}")
                bytes_sent = runner.node_communicator.bytes_sent
                print(f"Data sent at this tims: {round(bytes_sent/2**20,3)} Megabytes")
                

                if my_id in new_committee['ids'] or my_id in old_committee['ids']:
                    try:
                        dpss_task.cancel()
                    except:
                        logging.debug("Processed killed!")

                # final_time = time.time()
                # print(f"ACSS all nodes output time: {final_time-begin_time}")

            bytes_sent = runner.node_communicator.bytes_sent
            print(f"Total data sent: {round(bytes_sent/2**20,3)} Megabytes")
            print(runner.node_communicator.bytes_count)
            all_bws = process_bw(runner.node_communicator.bytes_count, n)

            send_beacon(2*n+1, ("BEACON","end"))
            send_beacon(2*n, ("BEACON","end"))


            for k,v in all_bws.items():
                print(f"Data Sent during {k} phase is {round((100*v)/bytes_sent,3)}%")
            print(f"--"*50)

        con = 0
        if my_id == 2*n+1:
            while True:
                print(con)
                sender, msg = await recv_beacon()
                if msg[0] == "BEACON":
                    con += 1
                    if con == n:
                        beacon_old_task.cancel()
                        break
            print("beacon_old_task cancelled")
        elif my_id == 2*n:
            while True:
                sender, msg = await recv_beacon()
                if msg[0] == "BEACON":
                    con += 1
                    if con == n:
                        beacon_new_task.cancel()
                        break
            print("beacon_new_task cancelled")

def process_bw(raw,n):
    mvba_components = raw['BA0']
    for j in range(n):
        key = f'C-{j}'
        if key in raw:
            mvba_components += raw[key]
        key = f'BA{j}'
        if key in raw:
            mvba_components += raw[key]
    
    return {'ACSS': raw['CSS'], 
            'Consistency check': raw['CON'], 
            'MVBA': mvba_components}



if __name__ == "__main__":
    from scripts.dpss.config import HbmpcConfig

    HbmpcConfig.load_config()


    
    loop = uvloop.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(
            _run(
                HbmpcConfig.peers,
                HbmpcConfig.N,
                HbmpcConfig.t,
                HbmpcConfig.k,
                HbmpcConfig.my_id,
                HbmpcConfig.time,
                HbmpcConfig.field,
                HbmpcConfig.omega,
                HbmpcConfig.dealer_id,
                HbmpcConfig.batch_size,
                HbmpcConfig.fault_flag
            )
        )
    finally:
        loop.close()