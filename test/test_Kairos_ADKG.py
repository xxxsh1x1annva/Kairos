from adkg.poly_commit_hybrid import PolyCommitHybrid
from pytest import mark, fixture
import logging
from adkg.polynomial import polynomials_over
from Kairos.protocol.LT_Kairos import ADKG
import asyncio
import numpy as np
import uvloop
asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
# from pypairing import ZR, G1, blsmultiexp as multiexp, dotprod
# from pypairing import Curve25519ZR as ZR, Curve25519G as G1, curve25519multiexp as multiexp, curve25519dotprod as dotprod
    
import time

logger = logging.getLogger(__name__)
logger.setLevel(logging.NOTSET)

@fixture(scope="session")
def num(pytestconfig):
    return pytestconfig.getoption("num")

@fixture(scope="session")
def ths(pytestconfig):
    return pytestconfig.getoption("ths")

@fixture(scope="session")
def deg(pytestconfig):
    return pytestconfig.getoption("deg")

@fixture(scope="session")
def curve(pytestconfig):
    return pytestconfig.getoption("curve")


def get_avss_params(n, G1, ZR):
    g, h = G1.rand(b'g'), G1.rand(b'h')
    public_keys, private_keys = [None] * n, [None] * n
    for i in range(n):
        private_keys[i] = ZR.hash(str(i).encode())
        public_keys[i] = pow(g, private_keys[i])
    return g, h, public_keys, private_keys


def gen_vector(t, n, field):
    rows = n - 2 * t
    cols = n - t

    x_vals = [field(i + 1) for i in range(rows)] 

    matrix = []
    for x in x_vals:
        row = [x ** j for j in range(cols)]
        matrix.append(row)

    return matrix

@mark.asyncio
async def test_adkg(test_router, curve="bls12381"):
    t = 1
    deg = 1
    n = 4
    batch_size = 2

    if curve == "bls12381":
        from pypairing import ZR, G1, blsmultiexp as multiexp, dotprod  
    else:
        from pypairing import Curve25519ZR as ZR, Curve25519G as G1, curve25519multiexp as multiexp, curve25519dotprod as dotprod
    
    assert n > 3*t and deg < n-t
    
    logging.info(f"ADKG Experiment with n:{n}, t:{t}, deg:{deg}")

    g, h, pks, sks = get_avss_params(n, G1, ZR)
    sends, recvs, _ = test_router(n, maxdelay=0.01)
    pc = PolyCommitHybrid(g, h, ZR, multiexp)
    mat = gen_vector(t, n, ZR)

    dkg_tasks = [None] * n # async task for adkg
    dkg_list = [None] * n #

    start_time = time.time()
    curve_params = (ZR, G1, multiexp, dotprod)

    for i in range(n):
        dkg = ADKG(pks, sks[i], g, h, n, t, deg, i, sends[i], recvs[i], pc, curve_params, mat, batch_size)
        dkg_list[i] = dkg
        dkg_tasks[i] = asyncio.create_task(dkg.run_adkg(start_time))

    await asyncio.gather(*dkg_tasks)
    
    outputs = await asyncio.gather(
        *[dkg_list[i].output_queue.get() for i in range(n)]
    )
    for dkg in dkg_list:
        dkg.kill()
    for task in dkg_tasks:
        task.cancel()
    
    
    shares = [[] for _ in range(batch_size)]
    for i in range(t+1):
        for idx in range(batch_size):
            shares[idx].append([i+1, outputs[i][3][idx]])

    logging.debug(f"shares = {shares}")

    poly = polynomials_over(ZR)
    msk = [poly.interpolate_at(shares[idx],0) for idx in range(batch_size)]
    mpk = [g**msk[idx] for idx in range(batch_size)]

    logging.debug(f"msk = {msk}")
    logging.debug(f"mpk = {mpk}")

    for i in range(n):
        for idx in range(batch_size):
            assert(mpk[idx] == outputs[i][2][idx])

    # mks_set = outputs[0][1]
    # for i in range(1, n):
    #     assert mks_set == outputs[i][1]

    # mks_sum = ZR(0)
    # for node in mks_set:
    #     mks_sum = mks_sum + outputs[node][0]
    # assert msk == mks_sum

    # def check_degree(claimed_degree, points):
    #     dual_code = gen_dual_code(n, claimed_degree, poly)
    #     check = dot(points, dual_code)
    #     return check == ZR(0)

    # def gen_dual_code(n, degree, poly):
    #     def get_vi(i, n):
    #         out = ZR(1)
    #         for j in range(1, n+1):
    #             if j != i:
    #                 out = out / (i-j)
    #         return out
    #     q = poly.random(n -degree -2)
    #     q_evals = [q(i+1) for i in range(n)]
    #     return [q_evals[i] * get_vi(i+1, n) for i in range(n)]
    

    # def dot(a, b):
    #     res = ZR(0)
    #     for i in range(len(a)):
    #         res = res + a[i][1]*b[i]
    #     return res
    

    # assert not check_degree(deg-1, shares)
    # assert check_degree(deg, shares)