import time
import pytest
from pypairing import G1 as G
from pypairing import ZR as ZR

# Test the time of group exponentiation operations
def test_group_math_time():
   

    g = G.rand(b'g')  # Generate a random group element
    x = [None] * (128 ** 2)  # Initialize an array to store the exponents
    h1 = [None] * (128 ** 2)
    h2 = [None] * (128 ** 2)

    for i in range (128 * 128):
        h1[i] = G.rand()
        h2[i] = G.rand()

    start_time = time.time()  # Record the start time

    for i in range(128 * 7 + 128):
        x[i] = ZR.hash(str(i).encode())  # Generate a ZR element by hashing the index
        pow(g, x[i])  # Perform the group exponentiation g^x[i]

    end_time = time.time()  # Record the end time
    duration = end_time - start_time  # Calculate the total execution time
    print(f"exp execution time: {duration:.4f} seconds")

    for i in range (128 * 128):
        h1[i] * h2[i]

    end_time = time.time()  # Record the end time
    duration = end_time - start_time  # Calculate the total execution time

    print(f"Total execution time: {duration:.4f} seconds")  # Print the execution time

# Test the time of group exponentiation operations
def test_group_math_time_2():
   

    g = G.rand(b'g')  # Generate a random group element
    x = [None] * (128 ** 2)  # Initialize an array to store the exponents

    start_time = time.time()  # Record the start time

    for i in range(128 * 7):
        x[i] = ZR.hash(str(i).encode())  # Generate a ZR element by hashing the index
        pow(g, x[i])  # Perform the group exponentiation g^x[i]

    end_time = time.time()  # Record the end time
    duration = end_time - start_time  # Calculate the total execution time
    print(f"exp execution time: {duration:.4f} seconds")


# def test_group_math():
#     from pypairing import G1
#     from pypairing import ZR

#     g = G1.rand()
#     g2 = g ** 1
#     g3 = g2 ** 1
#     a = ZR.rand()
#     assert g**a == g2**a
#     nega = a * -1
#     assert g**a == g**(nega * -1)
#     assert g**a == (g**(nega))**-1
#     g.preprocess(8)
#     g2.preprocess(4)
#     assert g**a == g3**a
#     assert g**a == g2**a
#     h = G1.rand()
#     h2 = G1.rand()
#     assert h / h2 == h * h2 ** -1
#     assert (h ** -1) ** -1 == h
