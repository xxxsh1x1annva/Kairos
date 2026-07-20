import asyncio
from pytest import mark
from random import randint
import logging
from Kairos.distribute.random_beacon import RandomBeacon

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)



@mark.asyncio
async def test_random_beacon_custom(test_router, galois_field):
    t = 1
    n = 4
    receiver_ids = list(range(n))
    dealer_ids = [n]  # extra ID as beacon listener
    all_ids = receiver_ids + dealer_ids

    sends, recvs, _ = test_router(max(all_ids) + 1)
    field = galois_field

    beacon = RandomBeacon(
        threshold=t,
        receiver_ids=receiver_ids,
        send=sends[n],  # sender from beacon
        recv=recvs[n],  # recv channel for beacon
        field=field
    )
    beacon_task = asyncio.create_task(beacon.run())

    sid = "test-session-123"
    outputs = [asyncio.Queue() for _ in receiver_ids]

    # 创建监听任务
    async def listen(i):
        sender, (s_recv, value) = await recvs[i]()
        await outputs[i].put((s_recv, value))
        logger.info(f"Receiver {i} got beacon value {value} for session {s_recv}")

    listeners = [asyncio.create_task(listen(i)) for i in receiver_ids]

    # 发送 t+1 个请求
    for i in range(t + 1):
        sends[i](n, sid)

    # 等待所有人接收
    outs = [await outputs[i].get() for i in range(n)]

    values = [v for (_, v) in outs]
    assert all(v == values[0] for v in values), "All outputs must agree on beacon value"

    logger.info(f"Beacon result: session={sid}, value={values[0]}")
    beacon_task.cancel()
