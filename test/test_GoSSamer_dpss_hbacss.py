from pytest import mark
from Kairos.crypto.polynomial import polynomials_over, get_omega
from Kairos.protocol.GoSSamer_dpss import Gossamer_dpss
from Kairos.distribute.random_beacon import RandomBeacon
from Kairos.util.misc import print_exception_callback
from Kairos.protocol.hbacss.poly_commit_const import PolyCommitConstDL as PolyCommitConst
from Kairos.protocol.hbacss.poly_commit_const import gen_pc_const_dl_crs as gen_pc_const_crs
from Kairos.protocol.GoSSamer_dpss_hbacss import Gossamer_dpss_hbacss
from functools import partial
import asyncio
import uvloop
asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
import time
from pypairing import ZR, G1
import logging
logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

def gen_vector(t, n, field):
    rows = n - 2 * t
    cols = n - t

    x_vals = [field(i + 1) for i in range(rows)] 

    matrix = []
    for x in x_vals:
        row = [x ** j for j in range(cols)]
        matrix.append(row)

    return matrix

def get_avss_params(ids, t):
    from pypairing import ZR, G1
    # from pypairing import Curve25519ZR as ZR, Curve25519G as G1
    g = G1.rand()
    h = G1.rand()
    n = len(ids)

    private_keys = [ZR.rand() for i in range(n)]
    public_keys = {ids[i]:g ** private_keys[i] for i in range(n)}
    return g, h, public_keys, private_keys

@mark.asyncio
async def test_adpss(test_router):
    field = ZR


    # secrets = [field(41159036421611467442090451302566012069049349334809617170315990575971052704994), field(26613645111049521733966451183332852362591295703175983545240153772197416628883), field(29460070783568950970441013548412562795859870196106742718208642842560915056928), field(51405523178241280961951608469156257302276820870034062067222688148386993714494)]

    # # (1,x1),(2,x2)
    # shares = [[field(36018453424878349788803167720757048739630150952382826809899998855214010404503), 
    #            field(13877299073109229365953149070254817097238898062572502223798977339994238760566), 
    #            field(946860663599006668502726088904932711682492743006569874734073054739133047558), 
    #            field(8748154093824484001491311165435957488850291980068233140054796688399837491515)], 
    #            [field(30877870428145232135515884138948085410210952569956036449484007134456968104012),
    #             field(1140953035168936997939846957176781831886500421969020902357800907791060892249), 
    #             field(24869525718755252846012179137583268465195667790434034853863161966855932222701), 
    #             field(18526660184533877520478754369901623513114315590630042035490563928351262453049)], 
    #             [field(25737287431412114482228600557139122080791754187529246089068015413699925803521), 
    #              field(40840482172354835109374285352284712404224655281893177403520283175526464208445), 
    #              field(48792190773911499023521632186261604218708842837861499832992250878972731397844), 
    #              field(28305166275243271039466197574367289537378339201191850930926331168302687414583)], 
    #              [field(20596704434678996828941316975330158751372555805102455728652023692942883503030), 
    #               field(28104136134414542741360983239206677138872257641289696082079106743323286340128), 
    #               field(20278980653941554721583344726753974134531465384761326989517681091150949388474), 
    #               field(38083672365952664558453640778832955561642362811753659826362098408254112376117)]]

    batch_size = 16 # B % (t + 1) = 0
    t = 1 # t + 1 = 2 ^ k
    n = 3 * t + 1
    t_prime = t
    n_prime = n

    # pad batch_size 
    batch_size = batch_size + (batch_size % (t + 1))

    Poly = polynomials_over(field)

    


    # offline shares gen
    secrets = [field.random() for _ in range(batch_size)]

    polynomials = []
    for secret in secrets:
        polynomials.append(Poly.random(t, secret))
    
    shares = []
    for i in range(n):
        _shares = [_p(i + 1) for _p in polynomials]
        shares.append(_shares)


    old_committee, new_committee = {}, {}

    old_committee['ids'], old_committee['n'], old_committee['t'], old_committee['omega'] = list(range(n)), n, t, None
    new_committee['ids'], new_committee['n'], new_committee['t'], new_committee['omega'] = list(range(n, n+n_prime)), n_prime, t_prime, None
    ids = old_committee['ids'] + new_committee['ids']

    sends, recvs, _ = test_router(old_committee['n'] + new_committee['n'] + 2, maxdelay = 0.1, seed = 2)

    g, h, pks, sks = get_avss_params(ids, t)
    alpha = ZR.random()
    crs = gen_pc_const_crs(t, alpha=alpha, g=g)
    pc = PolyCommitConst(crs)


    output_list = [None] * len(ids)
    dpss_tasks = [None] * len(ids)
    
    beacon_old = RandomBeacon(old_committee['t'], old_committee['ids'], sends[-1], recvs[-1], field)
    old_committee['beacon_dealer_id'] = old_committee['n'] + new_committee['n'] + 1
    beacon_old_task = asyncio.create_task(beacon_old.run())

    beacon_new = RandomBeacon(new_committee['t'], new_committee['ids'], sends[-2], recvs[-2], field)
    new_committee['beacon_dealer_id'] = old_committee['n'] + new_committee['n']
    beacon_new_task = asyncio.create_task(beacon_new.run())

    old_committee['matrix'] = gen_vector(old_committee['t'], old_committee['n'], field)
    new_committee['matrix'] = gen_vector(new_committee['t'], new_committee['n'], field)

    
    for i in range(len(ids)):
        
        dpss = Gossamer_dpss_hbacss(old_committee, new_committee, ids[i], sends[ids[i]], recvs[ids[i]], field, batch_size, pks, sks[i], g, h, G1, ZR, pc)
        output_list[i] = dpss

        if ids[i] in old_committee['ids']:
            dpss_tasks[i] = asyncio.create_task(dpss.adpss(0, shares=shares[i]))
        else:
            dpss_tasks[i] = asyncio.create_task(dpss.adpss(0))
        dpss_tasks[i].add_done_callback(print_exception_callback)


    outputs = await asyncio.gather(
        *[output_list[id].output_queue.get() for id in new_committee['ids']]
    )

    logger.debug(f"All receiver nodes output")
    logger.debug(f"outputs = {outputs}")

    current = asyncio.current_task()
    pending = [
        task for task in asyncio.all_tasks()
        if task is not current and not task.done()
    ]
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)

    # for _dpss in output_list:
    #     _dpss.kill()
    # for i in range(len(ids)):
    #     dpss_tasks[i].cancel()

    t_plus_1 = len(outputs[0])
    secrets_new = []
    

    for i in range(t_plus_1):
        values_for_reconstruction = []
        logger.debug(f"\n--- f_{i}(x, 0) shares ---")

        for j, shares in enumerate(outputs):
            y = shares[i]
            values_for_reconstruction.append((new_committee['ids'][j] + 1, y))
            if len(values_for_reconstruction) >= t + 1:
                break

        secret = Poly.interpolate_at(values_for_reconstruction, 0)
        logger.debug(f"→ Reconstructed f_{i}(0) = {secret}")
        secrets_new.append(secret)

    

    assert secrets == secrets_new, f"secrets = {secrets}, secrets_new = {secrets_new}"
    
@mark.asyncio
async def test_adpss_high(test_router):
    field = ZR


    # secrets = [field(41159036421611467442090451302566012069049349334809617170315990575971052704994), field(26613645111049521733966451183332852362591295703175983545240153772197416628883), field(29460070783568950970441013548412562795859870196106742718208642842560915056928), field(51405523178241280961951608469156257302276820870034062067222688148386993714494)]

    # # (1,x1),(2,x2)
    # shares = [[field(36018453424878349788803167720757048739630150952382826809899998855214010404503), 
    #            field(13877299073109229365953149070254817097238898062572502223798977339994238760566), 
    #            field(946860663599006668502726088904932711682492743006569874734073054739133047558), 
    #            field(8748154093824484001491311165435957488850291980068233140054796688399837491515)], 
    #            [field(30877870428145232135515884138948085410210952569956036449484007134456968104012),
    #             field(1140953035168936997939846957176781831886500421969020902357800907791060892249), 
    #             field(24869525718755252846012179137583268465195667790434034853863161966855932222701), 
    #             field(18526660184533877520478754369901623513114315590630042035490563928351262453049)], 
    #             [field(25737287431412114482228600557139122080791754187529246089068015413699925803521), 
    #              field(40840482172354835109374285352284712404224655281893177403520283175526464208445), 
    #              field(48792190773911499023521632186261604218708842837861499832992250878972731397844), 
    #              field(28305166275243271039466197574367289537378339201191850930926331168302687414583)], 
    #              [field(20596704434678996828941316975330158751372555805102455728652023692942883503030), 
    #               field(28104136134414542741360983239206677138872257641289696082079106743323286340128), 
    #               field(20278980653941554721583344726753974134531465384761326989517681091150949388474), 
    #               field(38083672365952664558453640778832955561642362811753659826362098408254112376117)]]

    batch_size = 16 # B % (t + 1) = 0
    t = 1 # t + 1 = 2 ^ k
    n = 3 * t + 1
    d = 3
    t_prime = t
    n_prime = n
    d_prime = d

    # pad batch_size 
    batch_size = batch_size + (batch_size % (t + 1))

    Poly = polynomials_over(field)


    # offline shares gen
    secrets = [field.random() for _ in range(batch_size)]

    polynomials = []
    for secret in secrets:
        polynomials.append(Poly.random(t, secret))
    
    shares = []
    for i in range(n):
        _shares = [_p(i + 1) for _p in polynomials]
        shares.append(_shares)


    old_committee, new_committee = {}, {}

    old_committee['ids'], old_committee['n'], old_committee['t'], old_committee['omega'] = list(range(n)), n, t, None
    new_committee['ids'], new_committee['n'], new_committee['t'], new_committee['omega'] = list(range(n, n+n_prime)), n_prime, t_prime, None
    ids = old_committee['ids'] + new_committee['ids']

    sends, recvs, _ = test_router(old_committee['n'] + new_committee['n'] + 2, maxdelay = 0.1, seed = 2)

    g, h, pks, sks = get_avss_params(ids, t)
    alpha = ZR.random()
    crs = gen_pc_const_crs(t, alpha=alpha, g=g)
    pc = PolyCommitConst(crs)


    output_list = [None] * len(ids)
    dpss_tasks = [None] * len(ids)
    
    beacon_old = RandomBeacon(old_committee['t'], old_committee['ids'], sends[-1], recvs[-1], field)
    old_committee['beacon_dealer_id'] = old_committee['n'] + new_committee['n'] + 1
    beacon_old_task = asyncio.create_task(beacon_old.run())

    beacon_new = RandomBeacon(new_committee['t'], new_committee['ids'], sends[-2], recvs[-2], field)
    new_committee['beacon_dealer_id'] = old_committee['n'] + new_committee['n']
    beacon_new_task = asyncio.create_task(beacon_new.run())

    old_committee['matrix'] = gen_vector(old_committee['t'], old_committee['n'], field)
    new_committee['matrix'] = gen_vector(new_committee['t'], new_committee['n'], field)

    
    for i in range(len(ids)):
        
        dpss = Gossamer_dpss_hbacss(old_committee, new_committee, ids[i], sends[ids[i]], recvs[ids[i]], field, batch_size, pks, sks[i], g, h, G1, ZR, pc, d_prime)
        output_list[i] = dpss

        if ids[i] in old_committee['ids']:
            dpss_tasks[i] = asyncio.create_task(dpss.adpss(0, shares=shares[i]))
        else:
            dpss_tasks[i] = asyncio.create_task(dpss.adpss(0))
        dpss_tasks[i].add_done_callback(print_exception_callback)


    outputs = await asyncio.gather(
        *[output_list[id].output_queue.get() for id in new_committee['ids']]
    )

    logger.debug(f"All receiver nodes output")
    logger.debug(f"outputs = {outputs}")

    current = asyncio.current_task()
    pending = [
        task for task in asyncio.all_tasks()
        if task is not current and not task.done()
    ]
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)

    # for _dpss in output_list:
    #     _dpss.kill()
    # for i in range(len(ids)):
    #     dpss_tasks[i].cancel()

    t_plus_1 = len(outputs[0])
    secrets_new = []
    

    for i in range(t_plus_1):
        values_for_reconstruction = []
        logger.debug(f"\n--- f_{i}(x, 0) shares ---")

        for j, shares in enumerate(outputs):
            y = shares[i]
            values_for_reconstruction.append((j + 1, y))
            if len(values_for_reconstruction) >= d + 1:
                break

        secret = Poly.interpolate_at(values_for_reconstruction, 0)
        logger.debug(f"→ Reconstructed f_{i}(0) = {secret}")
        secrets_new.append(secret)

    # Split secrets into B groups of l+1 elements each and interpolate to get polynomial's 0-point
    l = d_prime  # high threshold parameter
    elements_per_group = l + 1
    total_secrets = len(secrets)
    
    B = total_secrets // elements_per_group
    
    # Split secrets into groups and interpolate each group
    secret_groups = []
    interpolated_secrets = []
    
    for group_idx in range(B):
        start_idx = group_idx * elements_per_group
        end_idx = start_idx + elements_per_group
        group = secrets[start_idx:end_idx]
        secret_groups.append(group)
        
        # Prepare points for interpolation: (x, y) pairs
        # Use x values from 1 to l+1 for the l+1 secrets in this group
        interpolation_points = []
        for point_idx, secret_value in enumerate(group):
            x_coordinate = point_idx + 1  # x values: 1, 2, ..., l+1
            interpolation_points.append((x_coordinate, secret_value))
        
        zero_point = Poly.interpolate_at(interpolation_points)
        interpolated_secrets.append(zero_point)
        
        logger.debug(f'Group {group_idx}: interpolated {len(group)} secrets into degree-{l} polynomial, 0-point = {zero_point}')
    
    logger.debug(f'Split {total_secrets} secrets into {B} groups of {elements_per_group} elements each')
    logger.debug(f'Interpolated secrets (0-points): {interpolated_secrets}, secrets_new: {secrets_new}')
    

    assert interpolated_secrets == secrets_new, f"secrets = {interpolated_secrets}, secrets_new = {secrets_new}"