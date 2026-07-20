from adkg.poly_commit_hybrid import PolyCommitHybrid
from pytest import mark, fixture
import logging
from adkg.polynomial import polynomials_over

from Kairos.protocol.Kairos import ADKG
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
    # --- 参数设置 ---
    # t: 恶意节点容忍数量 (对应算法中的 f)
    # deg: 阈值 (对应算法中的 t)
    # n: 节点总数
    # batch_size: 批量处理的密钥数量 (对应算法中的 b)
    t = 1
    deg = 2
    n = 4
    batch_size = 2

    if curve == "bls12381":
        from pypairing import ZR, G1, blsmultiexp as multiexp, dotprod
    else:
        from pypairing import Curve25519ZR as ZR, Curve25519G as G1, curve25519multiexp as multiexp, \
            curve25519dotprod as dotprod

    # 算法要求 t_alg ∈ [f, n-f-1], 在代码中即 deg ∈ [t, n-t-1]
    # 检查: 2 ∈ [1, 4-1-1] -> 2 ∈ [1, 2]. 条件满足。
    assert deg >= t and deg <= n - t - 1

    logging.info(f"ADKG Experiment with n:{n}, t:{t}, deg:{deg}")

    # --- 环境初始化 ---
    g, h, pks, sks = get_avss_params(n, G1, ZR)
    sends, recvs, _ = test_router(n, maxdelay=0.01)
    pc = PolyCommitHybrid(g, h, ZR, multiexp)
    mat = gen_vector(t, n, ZR)

    # --- 运行 ADKG 协议 ---
    dkg_tasks = [None] * n  # async task for adkg
    dkg_list = [None] * n  #

    start_time = time.time()
    curve_params = (ZR, G1, multiexp, dotprod)

    for i in range(n):
        dkg = ADKG(pks, sks[i], g, h, n, t, deg, i, sends[i], recvs[i], curve_params, mat, batch_size)
        dkg_list[i] = dkg
        dkg_tasks[i] = asyncio.create_task(dkg.run_adkg(start_time))

    await asyncio.gather(*dkg_tasks)

    # --- 收集所有节点的输出 ---
    # outputs[i] = (values, mks, pk, sk_shares)
    outputs = await asyncio.gather(
        *[dkg_list[i].output_queue.get() for i in range(n)]
    )

    # --- 清理 ---
    for dkg in dkg_list:
        dkg.kill()
    for task in dkg_tasks:
        task.cancel()

    # --- 验证阶段 ---
    # 1. 重构主密钥 (Master Secret Key)
    # 为了重构一个次数为 `deg` 的多项式，我们需要 `deg + 1` 个点（份额）
    # 我们从前 `deg + 1` 个诚实节点收集它们的私钥份额 `sk_shares`

    shares = [[] for _ in range(batch_size)]

    num_shares_for_interpolation = deg + 1
    for i in range(num_shares_for_interpolation):
        # outputs[i][3] 是节点 i 的私钥份额向量 sk_shares
        for idx in range(batch_size):
            # 份额点的 x 坐标是节点ID+1, y 坐标是对应的私钥份额
            shares[idx].append([i + 1, outputs[i][3][idx]])

    logging.debug(f"shares for interpolation = {shares}")

    # 2. 插值计算主密钥，并在 x=0 处求值
    poly = polynomials_over(ZR)
    msk = [poly.interpolate_at(shares[idx], 0) for idx in range(batch_size)]

    # 3. 根据主密钥计算主公钥
    mpk = [g ** msk[idx] for idx in range(batch_size)]

    logging.debug(f"Reconstructed Master Secret Key (msk) = {msk}")
    logging.debug(f"Reconstructed Master Public Key (mpk) = {mpk}")

    # 4. 验证
    # 检查所有节点输出的最终公钥 `pk` 是否与我们重构出的主公钥 `mpk` 一致
    # 这同时验证了所有诚实节点都得出了相同的公钥
    for i in range(n):
        for idx in range(batch_size):
            # outputs[i][2] 是节点 i 计算出的最终聚合公钥 pk
            assert (mpk[idx] == outputs[i][2][idx])

    logging.info("Verification successful: All nodes produced the correct public key.")

    # mks_set = outputs[0][1]
    # for i in range(1, n):
    #     assert mks_set == outputs[i][1]

    # mks_sum = ZR(0)
    # for node in mks_set:
    #     mks_sum = mks_sum + outputs[node][0]
    # assert msk == mks_sum