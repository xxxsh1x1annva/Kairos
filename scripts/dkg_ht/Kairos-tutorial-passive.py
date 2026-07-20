"""
ADKG Kairos2 tutorial (tests Code 3 + Algorithm 5).

Run with:
    sh scripts/launch-tmuxlocal.sh scripts/adkg-kairos2-tutorial.py [NUM_NODES]
"""
import asyncio
import time
import logging
import uvloop
import numpy as np

from pypairing import ZR, G1, blsmultiexp as multiexp, dotprod
# from pypairing import Curve25519ZR as ZR, Curve25519G as G1, curve25519multiexp as multiexp, curve25519dotprod as dotprod

from Kairos.protocol.Kairos_passive import ADKG
from test.test_Kairos_HADKG2 import gen_vector
from Kairos.util.misc import print_exception_callback

logger = logging.getLogger("benchmark_logger")
logger.setLevel(logging.DEBUG)



def get_avss_params(n, G1):
    g, h = G1.hash(b'g'), G1.hash(b'h')
    public_keys, private_keys = [None] * n, [None] * n
    for i in range(n):
        private_keys[i] = ZR.hash(str(i).encode())
        public_keys[i] = pow(g, private_keys[i])
    return g, h, public_keys, private_keys


def process_bw(raw):

    get = lambda k: raw.get(k, 0)
    return {
        'ACSS': get('A'),
        'AGREEMENT(ABA)': get('B'),
        'RBC(all)': get('R'),
        'SCRIPT(v)': get('V'),
        'KEY DERIV': get('K')
    }


async def _run(peers, n, t, k, my_id, start_time, batch_size):
    g, h, pks, sks = get_avss_params(n, G1)

    mat = gen_vector(t, n, ZR)
    deg = n - t - 1

    curve_params = (ZR, G1, multiexp, dotprod)

    print("--" * 50)
    logging.info(f"ADKG Kairos2 Experiment with n:{n}, t:{t}, deg:{deg}, b:{batch_size}")

    from adkg.ipc import ProcessProgramRunner
    async with ProcessProgramRunner(peers, n, t, my_id) as runner:
        send, recv = runner.get_send_recv("ADKG")
        benchmark_logger = logging.LoggerAdapter(
            logging.getLogger("benchmark_logger"), {"node_id": my_id}
        )
        benchmark_logger.info(f"begin time: {time.localtime(time.time())}")

        with ADKG(pks, sks[my_id], g, h, n, t, deg, my_id, send, recv, curve_params, mat, batch_size) as adkg:
            while True:
                if time.time() > start_time:
                    break
                time.sleep(0.1)

            begin_time = time.time()
            adkg_task = asyncio.create_task(adkg.run_adkg(begin_time))
            adkg_task.add_done_callback(print_exception_callback)
            values, mks, pk, sk_shares = await adkg.output_queue.get()
            end_time = time.time()

            adkg_time = end_time - begin_time
            benchmark_logger.info("ADKG time: %f", adkg_time)

            try:
                adkg.kill()
                adkg_task.cancel()
            except Exception:
                logging.debug("Process killed!")

        bytes_sent = runner.node_communicator.bytes_sent
        benchmark_logger.info(f"Total data sent: {round(bytes_sent/2**20, 3)} MB")
        all_bws = process_bw(runner.node_communicator.bytes_count)
        benchmark_logger.info(f"all_bws: {all_bws}")
        for phase, v in all_bws.items():
            if bytes_sent > 0:
                benchmark_logger.info(f"Data Sent during {phase} is {round((100*v)/bytes_sent, 3)}%")
            else:
                benchmark_logger.info(f"Data Sent during {phase} is 0%")
        print("--" * 50)


if __name__ == "__main__":
    from scripts.dkg_ht.config import HbmpcConfig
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