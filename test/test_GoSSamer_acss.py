from pytest import mark
from random import randint
import math
import asyncio

from Kairos.crypto.polynomial import polynomials_over, get_omega
from Kairos.util.misc import print_exception_callback

from Kairos.protocol.GoSSamer.GoSSamer_acss_rust import Gossamer_acss, BadDealer
from pypairing import ZR

import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.ERROR)

@mark.asyncio
async def test_acss(test_router):
    t = 1
    n = 3 * t + 1
    batch_size = 20 * (t + 1)
    field = ZR
    
    sends, recvs, _ = test_router(n)

    values = [field.random() for _ in range(batch_size)] 
    dealer_id = randint(0, n - 1)

    acss_tasks = [None] * n
    acss_list = [None] * n

    

    for i in range(n):
        acss = Gossamer_acss(n, t, i, sends[i], recvs[i], field, None, range(n), batch_size)
        acss_list[i] = acss
        if i == dealer_id:
            acss_tasks[i] = asyncio.create_task(acss.acss(0, values=values))
        else:
            acss_tasks[i] = asyncio.create_task(acss.acss(0, dealer_id=dealer_id))
        acss_tasks[i].add_done_callback(print_exception_callback)

    outputs = await asyncio.gather(
        *[acss_list[i].output_queue.get() for i in range(n)]
    )

    logger.debug(f"All nodes output")
    
    logger.debug(f"outputs = {outputs}")

    for node_id in range(n):
        if acss_list[node_id] is not None:  
            acss_list[node_id].kill()
        if acss_tasks[node_id] is not None: 
            acss_tasks[node_id].cancel()

    n = len(outputs)
    t_plus_1 = len(outputs[0][2])  # number of secrets (each f_i(x, 0))
    secrets = []

    Poly = polynomials_over(field)

    original_secrets = values

    for i in range(t_plus_1):
        values = []
        logger.debug(f"\n--- f_{i}(x, 0) shares ---")
        
        for j, (_, _, shares, _) in enumerate(outputs):
            y = shares[i]
            values.append((j + 1, y))
            if len(values) >= t + 1:
                break

        # Reconstruct  using interpolation
        secret = Poly.interpolate_at(values, 0)
        
        logger.debug(f"→ Reconstructed f_{i}(0) = {secret}")
        secrets.append(secret)

    logger.debug(f'original secret = {original_secrets}')
    assert secrets == original_secrets


# @mark.asyncio
# async def test_acss_external_dealer_custom_receivers(galois_field, test_router):
#     t = 1
#     batch_size = 4
#     field = galois_field

    
#     receiver_ids = [4,5,6,7] 
#     dealer_id = 1  
#     all_ids = receiver_ids + [dealer_id]

#     n = len(receiver_ids)

#     sends, recvs, _ = test_router(max(all_ids) + 1)

#     values = [field.random() for _ in range(batch_size)]
#     logger.debug(f"External dealer ID: {dealer_id}")
#     logger.debug(f"Receiver IDs: {receiver_ids}, all ids {all_ids}")
#     logger.debug(f"Original secrets: {values}")

#     acss_tasks = {}
#     acss_list = {}

#     omega = get_omega(field, t + 1)

#     for node_id in all_ids:
#         acss = Gossamer_acss(
#             n=n,
#             t=t,
#             #batch_size=batch_size,
#             my_id=node_id,
#             send=sends[node_id],
#             recv=recvs[node_id],
#             field=field,
#             omega=omega,
#             receiver_ids = receiver_ids
#         )
#         acss_list[node_id] = acss

#         if node_id == dealer_id:
#             acss_tasks[node_id] = asyncio.create_task(acss.acss(0, values=values))
#         else:
#             acss_tasks[node_id] = asyncio.create_task(acss.acss(0, dealer_id=dealer_id))
#             acss_tasks[node_id].add_done_callback(print_exception_callback)

#     # Only collect output from the receiver nodes
#     outputs = await asyncio.gather(
#         *[acss_list[i].output_queue.get() for i in receiver_ids]
#     )

#     logger.debug(f"All receiver nodes output")
#     logger.debug(f"outputs = {outputs}")
    
#     for node_id in all_ids:
#         acss_tasks[node_id].cancel()
#         acss_list[node_id].kill()

#     t_plus_1 = len(outputs[0][2])
#     secrets = []
#     Poly = polynomials_over(field)

#     for i in range(t_plus_1):
#         values_for_reconstruction = []
#         logger.debug(f"\n--- f_{i}(x, 0) shares ---")

#         for j, (_, _, shares, _) in enumerate(outputs):
#             y = shares[i]
#             values_for_reconstruction.append((j + 1, y))
#             if len(values_for_reconstruction) >= t + 1:
#                 break

#         secret = Poly.interpolate_at(values_for_reconstruction, 0)
#         logger.debug(f"→ Reconstructed f_{i}(0) = {secret}")
#         secrets.append(secret)

#     assert secrets == values

@mark.asyncio
async def test_acss_share_fault(test_router):

    t = 1
    batch_size = 8
    field = ZR

    n=3*t+1
    receiver_ids = [i for i in range(n)]
    dealer_id = n  
    all_ids = receiver_ids + [dealer_id]

    n = len(receiver_ids)
            
    
    sends, recvs, _ = test_router(max(all_ids) + 1)

    values = [field.random() for _ in range(batch_size)]
    logger.debug(f"External dealer ID: {dealer_id}")
    logger.debug(f"Receiver IDs: {receiver_ids}, all ids {all_ids}")
    logger.debug(f"Original secrets: {values}")

    acss_tasks = {}
    acss_list = {}

    

    for node_id in all_ids:
        if node_id == dealer_id:
            acss = BadDealer(
                n=n,
                t=t,
                #batch_size=batch_size,
                my_id=node_id,
                send=sends[node_id],
                recv=recvs[node_id],
                field=field,
                omega=None,
                receiver_ids = receiver_ids,
                batch_size = batch_size
            )
        else:
            acss = Gossamer_acss(
                n=n,
                t=t,
                #batch_size=batch_size,
                my_id=node_id,
                send=sends[node_id],
                recv=recvs[node_id],
                field=field,
                omega=None,
                receiver_ids = receiver_ids,
                batch_size = batch_size
            )
        acss_list[node_id] = acss

        if node_id == dealer_id:
            acss_tasks[node_id] = asyncio.create_task(acss.acss(0, values=values))
        else:
            acss_tasks[node_id] = asyncio.create_task(acss.acss(0, dealer_id=dealer_id))
            acss_tasks[node_id].add_done_callback(print_exception_callback)

    # Only collect output from the receiver nodes
    outputs = await asyncio.gather(
        *[acss_list[i].output_queue.get() for i in receiver_ids]
    )

    logger.debug(f"All receiver nodes output")
    logger.debug(f"outputs = {outputs}")
    
    for node_id in all_ids:
        if acss_list[node_id] is not None:
            acss_list[node_id].kill()
        if acss_tasks[node_id] is not None:
            acss_tasks[node_id].cancel()
        

    t_plus_1 = len(outputs[0][2])
    secrets = []
    Poly = polynomials_over(field)

    for i in range(t_plus_1):
        values_for_reconstruction = []
        logger.debug(f"\n--- f_{i}(x, 0) shares ---")

        for j, (_, _, shares, _) in enumerate(outputs):
            y = shares[i]
            values_for_reconstruction.append((j + 1, y))
            if len(values_for_reconstruction) >= t + 1:
                break

        secret = Poly.interpolate_at(values_for_reconstruction, 0)
        logger.debug(f"→ Reconstructed f_{i}(0) = {secret}, original = {values[i]}")
        secrets.append(secret)

    assert secrets == values