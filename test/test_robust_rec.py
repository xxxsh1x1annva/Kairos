import pytest
import asyncio
from types import SimpleNamespace
import random
from Kairos.crypto.polynomial import polynomials_over, EvalPoint
from Kairos.crypto.field import GF, GFElement
from pypairing import ZR
import logging
from Kairos.crypto.robust_reconstruction import robust_reconstruct
from adkg.elliptic_curve import Subgroup
from adkg.exceptions import adkgError
from Kairos.crypto.batch_reconstruction import batch_reconstruct

def make_shares(B, poly, n, field):
    shares = []
    for x in range(1, n + 1):
        share = []
        for b in range(B):
            share.append(poly[b](x))
        shares.append((x, share))
    return shares


def make_futures(shares):
    futures = []
    for idx, val in shares:
        fut = asyncio.Future()
        fut.set_result((idx, val))
        futures.append(fut)
    return futures




@pytest.mark.asyncio
async def test_robust_reconstruct_missing_false():
    field = GF(Subgroup.BLS12_381)  # for type
    n = 8
    t = 2
    B = 2

    res = asyncio.Future()

    polynomial = polynomials_over(field)
    
    poly = []
    for b in range(B):
        poly.append(polynomial.random(t))
    shares = make_shares(B, poly, n, field)

    print(shares)


    for b in range(B):
        x_vals = [idx for idx, _ in shares]
        y_vals = [val[b] for _, val in shares]
        share = list(zip(x_vals, y_vals))
        zero = polynomial.interpolate_at(share, 0)
        assert poly[b](0) == zero

    good_shares = random.sample(shares, n)
    futures = make_futures(good_shares)

    point = EvalPoint(field, n, use_omega_powers=False)

    reconstruction = asyncio.create_task(
        robust_reconstruct(futures, field, n, t, point, t, B)
    )

    def cb(r):
        p, errors = r.result()
        if p is None:
            logging.error(
                f"Robust reconstruction for share (id:) "
                f"failed with errors: {errors}!"
            )
            res.set_exception(
                adkgError(f"Failed to open share !")
            )
        else:
            res.set_result(p)

    reconstruction.add_done_callback(cb)

    robust_poly = await res

    assert [poly[b](0) for b in range(B)] == [robust_poly[b](0) for b in range(B)]



@pytest.mark.asyncio
async def test_robust_reconstruct_false_shares():
    field = GF(Subgroup.BLS12_381)  # for type
    n = 8
    t = 2
    B = 2

    res = asyncio.Future()

    polynomial = polynomials_over(field)
    
    poly = []
    for b in range(B):
        poly.append(polynomial.random(t))
    shares = make_shares(B, poly, n, field)

    print(shares)


    for b in range(B):
        x_vals = [idx for idx, _ in shares]
        y_vals = [val[b] for _, val in shares]
        share = list(zip(x_vals, y_vals))
        zero = polynomial.interpolate_at(share, 0)
        assert poly[b](0) == zero

    num_false_shares = t
    false_share_indices = random.sample(range(n), num_false_shares)

    modified_shares = []
    for i, (idx, val) in enumerate(shares):
        if i in false_share_indices:
            new_val = []
            for b in range(B):
                while True:
                    random_val = field.random()
                    if random_val != val[b]:
                        new_val.append(random_val)
                        break
            modified_shares.append((idx, new_val))
        else:
            modified_shares.append((idx, val))
    
    print(f"Modified {num_false_shares} shares at indices: {[modified_shares[i][0] for i in false_share_indices]}")
    print("Original shares:", shares)
    print("Modified shares:", modified_shares)

    futures = make_futures(modified_shares)

    point = EvalPoint(field, n, use_omega_powers=False)

    reconstruction = asyncio.create_task(
        robust_reconstruct(futures, field, n, t, point, t, B)
    )

    def cb(r):
        p, errors = r.result()
        if p is None:
            logging.error(
                f"Robust reconstruction for share (id:) "
                f"failed with errors: {errors}!"
            )
            res.set_exception(
                adkgError(f"Failed to open share !")
            )
        else:
            res.set_result(p)

    reconstruction.add_done_callback(cb)

    robust_poly = await res

    # print(f'robust_poly: {robust_poly}')
    # print(f'poly[0]: {poly[0]}')

    assert [poly[b](0) for b in range(B)] == [robust_poly[b](0) for b in range(B)]

