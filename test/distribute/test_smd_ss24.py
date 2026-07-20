from Kairos.distribute.smd_batch_rust_lk import SMD_SS24
from Kairos.crypto.polynomial import polynomials_over
from random import randint
from Kairos.util.misc import print_exception_callback
from pytest import mark
from asyncio import create_task, gather
from asyncio import Queue, Event
import os
import logging
from pypairing import ZR

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)


@mark.asyncio
async def test_smd_ss24_batch_custom_receivers(test_router):
    t = 1
    B = 4  # number of secrets (messages)
    
    receiver_ids = [0, 2, 3, 6]  # 自定义接收方
    n = len(receiver_ids)

    # dealer ID 不在 receiver_ids 中
    dealer_id = max(receiver_ids) + 1
    all_ids = receiver_ids + [dealer_id]

    sends, recvs, _ = test_router(max(all_ids) + 1)

    polynomial = polynomials_over(ZR)

    # 生成 B / (t+1) 个多项式，每个 degree 为 t
    polys = [polynomial.random(t) for _ in range(B // (t + 1))]

    # 每个接收者根据 i 的 index 得到对应消息
    personal_msgs = []
    for i in range(n):
        personal_msg = [poly(i) for poly in polys]
        personal_msgs.append(personal_msg)

    outputs = [Queue() for _ in range(n)]

    sid = "sidA"
    dist_tasks = [None] * (n + 1)

    for i in all_ids:
        dealer_msg = personal_msgs if i == dealer_id else None

        dist_tasks[all_ids.index(i)] = create_task(
            SMD_SS24(
                sid=sid,
                n=n,
                f=t,
                my_id=i,
                dealer_id=dealer_id,
                output=[outputs[i].put_nowait for i in range(n)],
                send=sends[i],
                recv=recvs[i],
                field=ZR,
                receiver_ids = all_ids
            ).distribute(dealer_msg)
        )
        dist_tasks[all_ids.index(i)].add_done_callback(print_exception_callback)

    logger.info("Waiting for receiver outputs")

    outs = [await outputs[i].get() for i in range(n)]

    assert len(set(outs)) == n
    
    for i in range(n):
        logger.info(f'node {i} output messages: {outs[i][0]}, original: {personal_msgs[i]}, bool: {outs[i] == personal_msgs[i]}')
        assert outs[i][0] == personal_msgs[i]
        

    logger.info(f'All nodes output message')

    for task in dist_tasks:
        task.cancel()

# @mark.asyncio
# async def test_smd_ss24_batch(test_router, galois_field):
#     n, t = 4, 1
#     B = 4
#     sends, recvs, _ = test_router(n)
#     dealer_id = randint(0, n - 1)

#     polynomial = polynomials_over(galois_field)

#     polys = []
#     for i in range(B // (t + 1)):
#         polys.append(polynomial.random(t))

#     personal_msgs = []
#     for i in range(n):
#         personal_msg = [poly(i).to_bytes() for poly in polys]
#         personal_msgs.append(b''.join(personal_msg))
    
#     outputs = [Queue() for _ in range(n)]

#     sid = "sidA"

#     # async def predicate(m=None):
#     #     return True 
    
#     dist_tasks = [None]*n

#     for i in range(n):
#         dealer_msg = personal_msgs if i == dealer_id else None
#         print(f'dealer_msg', dealer_msg)

#         dist_tasks[i] = create_task(
#             SMD_SS24(
#                 sid,
#                 n,
#                 t,
#                 i,
#                 dealer_id,
#                 outputs[i].put_nowait,
#                 sends[i],
#                 recvs[i],
#                 galois_field,
#             ).distribute(dealer_msg))
        
#         dist_tasks[i].add_done_callback(print_exception_callback)
    
#     logger.info(f'All nodes output message')
    
#     outs = [await outputs[i].get() for i in range(n)]

#     assert len(set(outs)) == n
    
#     # 校验每个 honest 节点收到正确的私密消息
#     for i in range(n):
#         assert outs[i] == personal_msgs[i]
#         logger.info(f'node {i} output messages: {outs[i]}, original: {personal_msgs[i]}, bool: {outs[i] == personal_msgs[i]}')

#     logger.info(f'All nodes output message')

#     for task in dist_tasks:
#         task.cancel()



# @mark.asyncio
# async def test_smd_ss24(test_router, galois_field):
#     n, t = 4, 1
#     sends, recvs, _ = test_router(n)
#     dealer_id = randint(0, n - 1)

#     polynomial = polynomials_over(galois_field)
#     poly = polynomial.random(t)

#     personal_msgs = [poly(i).to_bytes() for i in range(n)]
#     outputs = [Queue() for _ in range(n)]

#     sid = "sidA"

#     # async def predicate(m=None):
#     #     return True 
    
#     dist_tasks = [None]*n

#     for i in range(n):
#         dealer_msg = personal_msgs if i == dealer_id else None
#         print(f'dealer_msg', dealer_msg)

#         dist_tasks[i] = create_task(
#             SMD_SS24(
#                 sid,
#                 n,
#                 t,
#                 i,
#                 dealer_id,
#                 outputs[i].put_nowait,
#                 sends[i],
#                 recvs[i],
#                 galois_field,
#             ).distribute(dealer_msg))
        
#         # dist_tasks[i].add_done_callback(print_exception_callback)
    
#     logger.info(f'All nodes output message')
    
#     outs = [await outputs[i].get() for i in range(n)]

#     assert len(set(outs)) == n
    
#     # 校验每个 honest 节点收到正确的私密消息
#     for i in range(n):
#         assert outs[i] == personal_msgs[i]
#         logger.info(f'node {i} output messages: {outs[i]}, original: {personal_msgs[i]}, bool: {outs[i] == personal_msgs[i]}')

#     logger.info(f'All nodes output message')

#     for task in dist_tasks:
#         task.cancel()