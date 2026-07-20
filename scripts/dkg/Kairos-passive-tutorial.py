"""
ADKG tutorial.

Instructions:
   run this with
```
sh scripts/launch-tmuxlocal.sh scripts/adkg-tutorial.py [NUM\_NODES]
```
"""
from scripts.dkg.config import HbmpcConfig
from Kairos.protocol.LT_Kairos_passive import ADKG
from test.test_Kairos_ADKG import gen_vector
import asyncio
import time
import logging
import uvloop
import numpy as np
from Kairos.util.misc import print_exception_callback

from pypairing import ZR, G1, blsmultiexp as multiexp, dotprod
#from pypairing import Curve25519ZR as ZR, Curve25519G as G1, curve25519multiexp as multiexp, curve25519dotprod as dotprod

logger = logging.getLogger("benchmark_logger")
# logger.setLevel(logging.ERROR)
# Uncomment this when you want logs from this file.
logger.setLevel(logging.DEBUG)

console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter('%(message)s'))
logger.addHandler(console_handler)

def get_avss_params(n, G1):
    g, h = G1.hash(b'g'), G1.hash(b'h') 
    public_keys, private_keys = [None] * n, [None] * n
    for i in range(n):
        private_keys[i] = ZR.hash(str(i).encode())
        public_keys[i] = pow(g, private_keys[i])
    return g, h, public_keys, private_keys


async def _run(peers, n, t, k, my_id, start_time, batch_size):
    g, h, pks, sks = get_avss_params(n, G1)

    deg = k
    mat = gen_vector(t, n, ZR)
    deg = t
    curve_params = (ZR, G1, multiexp, dotprod)
    
    print(f"--"*50)
    logging.info(f"ADKG Experiment with n:{n}, t:{t}, deg:{deg}")

    from adkg.ipc import ProcessProgramRunner
    async with ProcessProgramRunner(peers, n, t, my_id) as runner:
        send, recv = runner.get_send_recv("ADKG")
        logging.debug(f"Start time: {(start_time)}, diff {(start_time-int(time.time()))}")
        benchmark_logger = logging.LoggerAdapter(
           logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
 
        with ADKG(pks, sks[my_id], g, h, n, t, deg, my_id, send, recv, curve_params, mat, batch_size) as adkg:
            while True:
                if time.time() > start_time:
                    break
                time.sleep(0.1)
            
            begin_time = time.time()
            adkg_task = asyncio.create_task(adkg.run_adkg(begin_time))
            adkg_task.add_done_callback(print_exception_callback)
            await adkg.output_queue.get()
            # await adkg_task
            end_time = time.time()
            adkg_time = end_time-begin_time
            benchmark_logger.info("ADKG time: %f", adkg_time)
            try:
                adkg.kill()
                adkg_task.cancel()
            except:
                logging.debug("Processed killed!")
        bytes_sent = runner.node_communicator.bytes_sent
        benchmark_logger.info(f"Total data sent: {round(bytes_sent/2**20,3)} Megabytes")
        all_bws = process_bw(runner.node_communicator.bytes_count)
        benchmark_logger.info(f"all_bws: {all_bws}")
        for k,v in all_bws.items():
            benchmark_logger.info(f"Data Sent during {k} phase is {round((100*v)/bytes_sent,3)}%")
        print(f"--"*50)
        

def process_bw(raw):
    return {'ACSS': raw['A'], 'AGREEMENT': raw['A']+raw['B'], 'RAND EX':raw['P'], 'KEY DERIV': raw['K']}



if __name__ == "__main__":
    from scripts.dkg.config import HbmpcConfig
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
                HbmpcConfig.batch_size
            )
        )
    finally:
        loop.close()