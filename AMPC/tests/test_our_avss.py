import asyncio
from contextlib import ExitStack
import inspect
from random import randint
from tokenize import String
from honeybadgermpc.betterpairing import G1, ZR
from honeybadgermpc.elliptic_curve import Subgroup
from honeybadgermpc.field import GF
from honeybadgermpc.poly_commit_const import gen_pc_const_crs
from honeybadgermpc.polynomial import get_omega, polynomials_over
from honeybadgermpc.utils.misc import print_exception_callback
from pytest import mark
from honeybadgermpc.our_avss import our_avss
from honeybadgermpc.poly_commit_const_dl import gen_pc_const_dl_crs
from tests.fixtures import test_router


# def get_avss_params_pyp(n, t):
#     from pypairing import G1
#     g, h = G1.rand(), G1.rand()
#     return g, h

def get_avss_params(n, t):
    g, h = G1.rand(), G1.rand()
    return g, h

# @mark.asyncio
# async def test(test_router):
#     from pypairing import G1, ZR
#     t = 2
#     n = 3 * t + 1 # 7
#     p = n-t-1 # 4
#     g, h = get_avss_params_pyp(n, p)
#     crs = gen_pc_const_dl_crs(t, g=g)
#     dealer_id = 0
#     avss_tasks = [None] * n
#     value = ZR.rand()

#     sends, recvs, _ = test_router(n)
    
#     with ExitStack() as stack:
#         avss_list = [None] * n
#         for i in range(n):
#             avss = our_avss(crs, n, t, p, i, sends[i], recvs[i])
#             avss_list[i] = avss
#             stack.enter_context(avss)
#             if i == dealer_id:
#                 avss_tasks[i] = asyncio.create_task(avss.avss(0, value=value))
#             else:
#                 avss_tasks[i] = asyncio.create_task(avss.avss(0, dealer_id=dealer_id))
#             avss_tasks[i].add_done_callback(print_exception_callback)
#         outputs = await asyncio.gather(
#             *[avss_list[i].output_queue.get() for i in range(n)]
#         )
#         shares = [[i+1, outputs[i][2]] for i in range(n)]
#         for task in avss_tasks:
#             task.cancel()
#         recovered = polynomials_over(ZR).interpolate_at(shares)
#         assert recovered == value

# @mark.asyncio
# async def test_share_faults(test_router):
#     from pypairing import G1, ZR
#     t = 2
#     n = 3 * t + 1 # 7
#     p = 2*t # 4
#     num_bivariate_poly = 4
#     g, h = get_avss_params_pyp(n, p)
#     crs = gen_pc_const_dl_crs(t, g=g)
#     dealer_id = 0
#     avss_tasks = [None] * n
#     secrets = [ZR.rand() for _ in range(t*num_bivariate_poly)]

#     sends, recvs, _ = test_router(n)
#     bad_ids = random.sample(range(1, n-1), t-1)


#     with ExitStack() as stack:
#         avss_list = [None] * n
#         for i in range(n):
#             avss = our_avss(crs, n, t, p, num_bivariate_poly, i, sends[i], recvs[i], bad_ids = bad_ids)
#             avss_list[i] = avss
#             stack.enter_context(avss)
#             if i == dealer_id:
#                 avss_tasks[i] = asyncio.create_task(avss.avss(0, value=secrets))
#             else:
#                 avss_tasks[i] = asyncio.create_task(avss.avss(0, dealer_id=dealer_id))
#             avss_tasks[i].add_done_callback(print_exception_callback)
#         outputs = await asyncio.gather(
#             *[avss_list[i].output_queue.get() for i in range(n)]
#         )
#         shares = [[i+1, outputs[i][2]] for i in range(n)]
#         for task in avss_tasks:
#             task.cancel()
#         interpolated = [[None for i in range(n)] for j in range(num_bivariate_poly)]
#         for i in range(num_bivariate_poly):
#             for j in range(n):
#                 outputs_with_no_none = list(filter(lambda item: item is not None,outputs[j][2]))
#                 print("outputs at j at 2: ", outputs_with_no_none)
#                 shares = [outputs_with_no_none[k][i] for k in range(len(outputs_with_no_none))]
#                 print("shares: ", shares)
#                 phi = polynomials_over(ZR).interpolate(shares)
#                 interpolated[i][j] = [j+1, phi(0)]
#                 print("interpolated: ", interpolated)
#         print("interpolated: ", interpolated)
#         for j in range(num_bivariate_poly):
#             recovered = [polynomials_over(ZR).interpolate_at(interpolated[j], i) for i in range(-t, 0, 1)]
#             print("recovered: ", recovered)
#             for i in range(t):
#                 assert recovered[i] == secrets[(j*t)+i]

@mark.asyncio
async def test_packed_secret_sharing(test_router):
    t = 2
    n = 3 * t + 1 # 7
    p = 2*t # 4
    num_secrets = (t) * 2
    g, _= get_avss_params(n, p)
    crs = gen_pc_const_dl_crs(t, g=g)
    dealer_id = 0
    avss_tasks = [None] * n
    secrets = [ZR.random() for _ in range(num_secrets)]

    sends, recvs, _ = test_router(n)
    
    with ExitStack() as stack:
        avss_list = [None] * n
        for i in range(n):
            avss = our_avss(crs, n, t, p, num_secrets, i, sends[i], recvs[i])
            avss_list[i] = avss
            stack.enter_context(avss)
            if i == dealer_id:
                avss_tasks[i] = asyncio.create_task(avss.avss(0, value=secrets))
            else:
                avss_tasks[i] = asyncio.create_task(avss.avss(0, dealer_id=dealer_id))
            avss_tasks[i].add_done_callback(print_exception_callback)
        outputs = await asyncio.gather(
            *[avss_list[i].output_queue.get() for i in range(n)]
        )
        
        for task in avss_tasks:
            task.cancel()

       
        interpolated = [[None for i in range(n)] for j in range(avss.num_bivariate_poly)]
        for i in range(avss.num_bivariate_poly):
            for j in range(n):
                for k in range(n):
                    # check received column evaluations and row evaluations are consistent
                    if outputs[k][2][1][j] is not None:
                        assert outputs[k][2][1][j][i] == outputs[j][2][0][k][i][1]
                shares = [outputs[j][2][0][k][i] for k in range(n)]
                phi = polynomials_over(ZR).interpolate(shares)
                interpolated[i][j] = [j+1, phi(0)]
        # check recovered secrets are correct
        for j in range(avss.num_bivariate_poly):
            recovered = [polynomials_over(ZR).interpolate_at(interpolated[j], i) for i in range(-t, 0, 1)]
            for i in range(t):
                assert recovered[i] == secrets[(j*t)+i]


@mark.asyncio
async def test_packed_secret_sharing_fft(test_router):
    t = 2
    n = 3 * t + 1 # 4
    p = 2*t # 4
    num_secrets = (t) * 1
    g, _= get_avss_params(n, p)
    crs = gen_pc_const_dl_crs(t, g=g)
    dealer_id = 0
    avss_tasks = [None] * n
    secrets = [ZR.random() for _ in range(num_secrets)]
    print("secrets: ", secrets)

    sends, recvs, _ = test_router(n)

    # Generate omegas
    n_padded = n 
    while n_padded & (n_padded - 1) != 0:
        n_padded += 1
    omega_n_padded = get_omega(ZR, n_padded)
    omega_n_padded_list = []
    for i in range(n):
        omega_n_padded_list.append(int(pow(omega_n_padded, i)))

    omega = {"n_padded": n_padded, "omega_n_padded": omega_n_padded, "omega_n_padded_list": omega_n_padded_list}
    
    with ExitStack() as stack:
        avss_list = [None] * n
        for i in range(n):
            avss = our_avss(crs, n, t, p, num_secrets, i, sends[i], recvs[i], omega=omega)
            avss_list[i] = avss
            stack.enter_context(avss)
            if i == dealer_id:
                avss_tasks[i] = asyncio.create_task(avss.avss(0, value=secrets))
            else:
                avss_tasks[i] = asyncio.create_task(avss.avss(0, dealer_id=dealer_id))
            avss_tasks[i].add_done_callback(print_exception_callback)
        outputs = await asyncio.gather(
            *[avss_list[i].output_queue.get() for i in range(n)]
        )
        for task in avss_tasks:
            task.cancel()
        interpolated = [[None for i in range(n)] for j in range(avss.num_bivariate_poly)]
        for i in range(avss.num_bivariate_poly):
            for j in range(n):
                shares = [(int(pow(omega_n_padded, outputs[j][2][0][k][i][0])), outputs[j][2][0][k][i][1]) for k in range(n)]
                print("shares: ", shares)
                phi = polynomials_over(ZR).interpolate(shares)
                interpolated[i][j] = (int(pow(omega_n_padded, j)), phi(0))
        print("interpolated: ", interpolated)
        for j in range(avss.num_bivariate_poly):
            recovered_poly = polynomials_over(ZR).interpolate(interpolated[j])
            print("recovered_poly: ", recovered_poly)
            recovered = [recovered_poly(i) for i in range(-t, 0, 1)]
            print("recovered: ", recovered)
            print("secrets: ", secrets)
            # recovered = [polynomials_over(ZR).interpolate_at(interpolated[j], i) for i in range(-t, 0, 1)]
            for i in range(t):
                print("i: ", i)
                assert recovered[i] == secrets[(j*t)+i]

@mark.asyncio
async def test_generate_binomial_polynomial_fft(test_router):
    t = 2
    n = 3 * t + 1 # 7
    p = 2*t # 4
    num_secrets = (t) * 1
    g, _= get_avss_params(n, p)
    crs = gen_pc_const_dl_crs(t, g=g)
    dealer_id = 0
    avss_tasks = [None] * n
    secrets = [ZR.rand() for _ in range(num_secrets)]
    poly = polynomials_over(ZR)

    values = [(i, secrets[i+t]) for i in range(-t, 0, 1)] # from -t to -1

    # Generate omegas
    # p_padded = p + 2
    # while p_padded & (p_padded - 1) != 0:
    #     p_padded += 1
    # # get p+1 evaluations of phi 0
    # omega_p_padded = get_omega(ZR, p_padded)
    # omega_p_padded_list = []
    # for i in range(1, p+2):
    #     omega_p_padded_list.append(pow(omega_p_padded, i))

    n_padded = n + 1
    while n_padded & (n_padded - 1) != 0:
        n_padded += 1
    omega_n_padded = get_omega(ZR, n_padded)
    omega_n_padded_list = []
    for i in range(1, n+1):
        omega_n_padded_list.append(pow(omega_n_padded, i))

    # omega = {"n_padded": n_padded, "p_padded": p_padded, "omega_p_padded": omega_p_padded, "omega_n_padded": omega_n_padded}

    omega = {"n_padded": n_padded, "omega_n_padded": omega_n_padded}


    evals, phi = generate_bivariate_poly_fft(poly, values, t, p, n, omega)
    
    secret_phi_eval = []
    # check evals interpolate to correct poly in x direction
    for i in range(n):
        eval_pairs = [(int(pow(omega_n_padded, j)), evals[i][j]) for j in range(n)]
        reconstructed_phi = poly.interpolate(eval_pairs)
        assert reconstructed_phi == phi[i]

    # check polynomials are degree t in x direction
    for i in range(n):
        assert poly.degree(phi[i]) == t
        secret_phi_eval.append((int(pow(omega_n_padded, i)), phi[i](0)))

    # check polynomials are degree p in y direction
    for i in range(n):
        temp_eval = []
        for j in range(n):
            # temp_eval.append((j+1, evals[j][i]))
            temp_eval.append((int(pow(omega_n_padded, j)), evals[j][i]))
        temp_poly = poly.interpolate(temp_eval)
        assert poly.degree(temp_poly) == p
   
    # check can reconstruct secrets
    print("secret phi eval: ", secret_phi_eval)
    secret_phi = poly.interpolate(secret_phi_eval)
    print("secret phi: ", secret_phi)
    for i in range(-t, 0, 1):
        assert secrets[i+t] == secret_phi(i)


    

def generate_bivariate_poly_fft(poly, values, t, p, n, omega):
    rand_points = [(i, ZR.random()) for i in range(1, t+2)]
    phi = poly.interpolate(values+rand_points) # degree 2t
    eval_of_phi = poly.evaluate_fft(phi, omega["omega_n_padded"], omega["n_padded"])[:p+1] # evaluated at omega^(0) to omega^(p)
    # eval_of_phi = (poly.evaluate_fft(phi, omega["omega_n_padded"], omega["n_padded"])) # evaluated at omega^(0) to omega^(n padded - 1). we will only keep p+1

    print("values: ", values)

    assert(eval_of_phi[-1] == phi(int(pow(omega["omega_n_padded"], p))))
    print("eval of phi: ", eval_of_phi)
    
    # encode evaluations of phi in phi0 to phip of degree t
    upper_phi = [poly.random(t, eval_of_phi[i]) for i in range(p+1)] # p+1 polynomials of degree t
    # upper_phi = [poly.random(t, eval_of_phi[i]) for i in range(omega["n_padded"])] # n padded "polynomials of degree t we will only keep p+1

    
    # evaluate phi(x) on first p+1 polynomials for x in [omega, omega^n]
    # upper_eval = [poly.evaluate_fft(upper_phi[k], omega["omega_n_padded"], omega["n_padded"])[:n] for k in range(p+1)] # n x p+1
    upper_eval = [poly.evaluate_fft(upper_phi[k], omega["omega_n_padded"], omega["n_padded"]) for k in range(p+1)] # n_padded x p+1


    # testing code
    upper_eval_pairs = []
    for i in range(p+1):
        upper_eval_pairs.append([(int(pow(omega["omega_n_padded"], j)), upper_eval[i][j]) for j in range(n)])
    
    interpolate_upper_eval_at_zero = [(int(pow(omega["omega_n_padded"], i)), poly.interpolate(upper_eval_pairs[i])(0)) for i in range(p+1)]
    reconstructed_phi = poly.interpolate(interpolate_upper_eval_at_zero)
    print("reconstructed phi: ", reconstructed_phi)
    print("phi at -t to -1: ", [phi(i) for i in range(-t, 0, 1)])
    print("reconstructed phi evaluated from -t to -1: ", [reconstructed_phi(i) for i in range(-t, 0, 1)])
    for i in range(len(values)):
        assert(values[i][1] == reconstructed_phi(-t+i))

    print("upper eval: ", upper_eval)

    # interpolate above evals column-wise to generate t more evaluations for n columns
    # lower_eval = [[None for _ in range(n)] for _ in range(n-(p+1))]
    lower_eval = [[None for _ in range(omega["n_padded"])] for _ in range(n-(p+1))]
    # for i in range(n):
    for i in range(omega["n_padded"]):
        # to_interpolate =  [[j, upper_eval[j][i]] for j in range(p+1)]
        to_interpolate =  [[int(pow(omega["omega_n_padded"], j)), upper_eval[j][i]] for j in range(p+1)]
        print("to interpolate: ", to_interpolate)
        temp_poly = poly.interpolate(to_interpolate)
        print("temp poly: ", temp_poly)
        assert poly.degree(temp_poly) == p
        # temp_eval = poly.evaluate_fft(temp_poly, omega_n_padded, n_padded)[p+2:]
        # for j in range(t):
        #     lower_eval[j].append(temp_eval[j])
        col_lower_eval = poly.evaluate_fft(temp_poly, omega["omega_n_padded"], omega["n_padded"])[p+1:]
        for j in range(n-(p+1)):
            # lower_eval[j][i] = temp_poly(int(pow(omega["omega_n_padded"], j+p+1)))
            lower_eval[j][i] = col_lower_eval[j]

        # testing
        for k in range(n-(p+1)):
            to_interpolate.append((int(pow(omega["omega_n_padded"], k+p+1)), lower_eval[k][i]))
        reconstructed_phi_i = poly.interpolate(to_interpolate)
        print("reconstructed phi i: ", reconstructed_phi_i)
        assert(reconstructed_phi_i == temp_poly)
        assert(poly.degree(reconstructed_phi_i) == p)

    # compute phi_p+2 to phi_n from lagrange interpolation
    lower_phi = []
    for i in range(n-(p+1)):
        # to_interpolate = [[int(pow(omega["omega_n_padded"], j)), lower_eval[i][j]] for j in range(n)]
        # lower_phi.append(poly.interpolate(to_interpolate))
        lower_phi.append(poly.interpolate_fft(lower_eval[i], omega["omega_n_padded"]))

    # testing
    eval = upper_eval+lower_eval
    eval_pairs = []
    for i in range(n):
        eval_pairs.append([(int(pow(omega["omega_n_padded"], j)), eval[i][j]) for j in range(n)])
    
    interpolate_upper_eval_at_zero = [(int(pow(omega["omega_n_padded"], i)), poly.interpolate(eval_pairs[i])(0)) for i in range(n)]
    reconstructed_phi = poly.interpolate(interpolate_upper_eval_at_zero)
    for i in range(p):
        print(i)
        assert(phi((int(pow(omega["omega_n_padded"], i)))) == poly.interpolate(eval_pairs[i])(0))

    print("reconstructed phi: ", reconstructed_phi)
    print("phi at -t to -1: ", [phi(i) for i in range(-t, 0, 1)])
    print("reconstructed phi evaluated from -t to -1: ", [reconstructed_phi(i) for i in range(-t, 0, 1)])
    for i in range(len(values)):
        assert(values[i][1] == reconstructed_phi(-t+i))

    return (upper_eval+lower_eval, upper_phi+lower_phi)

def get_omega(field, n, seed=None):
    """
    Given a field, this method returns an n^th root of unity.
    If the seed is not None then this method will return the
    same n'th root of unity for every run with the same seed

    This only makes sense if n is a power of 2!
    """
    # default_modulus = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
    assert n & n - 1 == 0, "n must be a power of 2"
    x = field.random(seed)
    if hasattr(field, 'modulus'):
        y = pow(x, (field.modulus - 1) // n)
    else:
        # if modulus is not defined, use q of BLS12-381
        y = pow(x, (Subgroup.BLS12_381 - 1) // n)
        
    if y == 1 or pow(y, n // 2) == 1:
        return get_omega(field, n)
    assert pow(y, n) == 1, "omega must be 2n'th root of unity"
    assert pow(y, n // 2) != 1, "omega must be primitive 2n'th root of unity"
    return y
