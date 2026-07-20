from Kairos.crypto.polynomial_bi import *
from random import randint, shuffle
from Kairos.crypto.polynomial import get_omega
from pypairing import ZR

def test_get_poly_x():
    field = ZR
    PolyBi = polynomials_over_bi(field)

    # Define f(x, y) = 1 + 2y + 3x + 4xy
    # Coeff matrix: [[1, 2], [3, 4]]
    p = PolyBi([[1, 2], [3, 4]])

    # f(x, 0) = 1 + 3x → coefficients in x: [1, 3]
    expected = [field(1), field(3)]
    result = p.get_poly_x(0)
    assert result.coeffs == [field(1), field(3)]

    # f(x, 1) = 3 + 7x → coefficients in x: [3, 7]
    expected = [field(3), field(7)]
    result = p.get_poly_x(1)
    assert result.coeffs == [field(3), field(7)]

    print("✅ test_get_poly_x passed.")

def test_get_poly_y():
    field = ZR
    PolyBi = polynomials_over_bi(field)

    # Define f(x, y) = 1 + 2y + 3x + 4xy
    # Coeff matrix: [[1, 2], [3, 4]]
    p = PolyBi([[1, 2], [3, 4]])

    # f(0, y) = 1 + 2y → coefficients in y: [1, 2]
    expected = [field(1), field(2)]
    result = p.get_poly_y(0)
    assert result.coeffs == expected

    # f(1, y) = 3 + 4y → coefficients in y: [3, 4]
    expected = [field(4), field(6)]
    result = p.get_poly_y(1)
    assert result.coeffs == expected

    print("✅ test_get_poly_y passed.")


def test_polynomial_bi_scalar_multiplication():
    field = ZR
    PolyBi = polynomials_over_bi(field)

    # Define a test bivariate polynomial: f(x, y) = 1 + 2y + 3x + 4xy
    p = PolyBi([[1, 2], [3, 4]])

    # Multiply by scalar 5 (as int)
    scalar = 5
    result = p.__rmul__(scalar)

    # Expected coefficients after multiplication
    expected_coeffs = [
        [field(5), field(10)],  # [1*5, 2*5]
        [field(15), field(20)]  # [3*5, 4*5]
    ]
    expected = PolyBi(expected_coeffs)

    # Check equality
    assert result.coeffs == expected.coeffs, f"Expected {expected.coeffs}, got {result.coeffs}"

    # Also test multiplication with a field element
    scalar_field = field(7)
    result2 = p.__rmul__(scalar_field)
    expected2 = PolyBi([
        [field(7), field(14)],
        [field(21), field(28)]
    ])
    assert result2.coeffs == expected2.coeffs, f"Expected {expected2.coeffs}, got {result2.coeffs}"

    print("✅ test_polynomial_bi_scalar_multiplication passed.")


def test_polynomial_bi_addition():
    field = ZR
    # Initialize field and bivariate polynomial class
    PolyBi = polynomials_over_bi(field)

    # Polynomial p1 = [[1, 2], [3]]
    # Represents f(x, y) = 1 + 2y + 3x
    p1 = PolyBi([[1, 2], [3]])

    # Polynomial p2 = [[4, 5], [1, 6]]
    # Represents g(x, y) = 4 + 5y + x + 6xy
    p2 = PolyBi([[4, 5], [1, 6]])

    # Expected result: p1 + p2 = [[5, 7], [4, 6]]
    # Represents h(x, y) = 5 + 7y + 4x + 6xy
    expected_coeffs = [[field(5), field(7)], [field(4), field(6)]]
    expected = PolyBi(expected_coeffs)

    # Perform addition
    result = p1 + p2

    # Check if the coefficients match the expected result
    assert result.coeffs == expected.coeffs, f"Expected {expected.coeffs}, got {result.coeffs}"

def test_strip_trailing_zeros_2d():
    # Input: Coefficient matrix with trailing zeros in rows and rows
    coeffs = [
        [1, 2, 0],      # x^0: 1 + 2y
        [3, 0, 0],      # x^1: 3
        [0, 0, 0],      # x^2: all zero
        [0, 0, 0]       # x^3: all zero
    ]

    # Expected cleaned result
    expected = [
        [1, 2],
        [3]
    ]

    cleaned = strip_trailing_zeros_bi(coeffs)
    assert cleaned == expected, f"Test failed!\nExpected: {expected}\nGot: {cleaned}"
    print("✅ strip_trailing_zeros_2d passed.")


# def test_random_bi_with_x_poly_0(polynomial, polynomial_bi): 
#     # Step 1: Generate random univariate polynomial f(x, 0)
#     x_poly_0 = polynomial.random(degree=7)

#     # Step 2: Generate bivariate polynomial with f(x, 0) fixed
#     degree_x = 7
#     degree_y = 7
#     fxy = polynomial_bi.random_bi(degree_x=degree_x, degree_y=degree_y, x_poly_0=x_poly_0)

#     # Step 3: Check that fxy(x, 0) == x_poly_0(x) for several values of x
#     for x_int in range(degree_x + 1):
#         x = ZR(x_int)
#         y = ZR(0)

#         val_bi = fxy(x, y)
#         val_uni = x_poly_0(x)

#         assert val_bi == val_uni, (
#             f"Mismatch at x={x_int}: fxy(x, 0) = {val_bi}, "
#             f"but x_poly_0(x) = {val_uni}"
#         )

#     print("✅ test_random_bi_with_x_poly_0 passed.")

# def test_evaluate_fft_bivariate(galois_field, polynomial_bi):
#     d = randint(210, 300)  # Random degree for the polynomial
#     # Create coefficients for a bivariate polynomial, example: f(x, y) = a0 + a1*x + a2*y + a3*x^2 + a4*x*y + a5*y^2
#     coeffs = [[galois_field.random().value for _ in range(d)] for _ in range(d)]  # Random coefficients for each power of x and y
    
#     # Create a bivariate polynomial using the random coefficients (2D list of coefficients)
#     poly = polynomial_bi(coeffs)  # Here we assume the polynomial class supports this kind of construction
    
#     n = len(coeffs)  # This should match the size of the coefficient grid (n x n)
    
#     # Ensure n is a power of 2
#     n = n if n & (n - 1) == 0 else 2 ** n.bit_length()

#     # Get omega for both x and y directions
#     omega_x = get_omega(galois_field, n)  # omega for the x variable
#     omega_y = get_omega(galois_field, n)  # omega for the y variable

#     # Evaluate the bivariate polynomial using FFT
#     fft_result = poly.evaluate_fft(omega_x, omega_y, n)

#     # Assert that the length of the result is n
#     assert len(fft_result) == n

#     # Verify that the FFT evaluation matches the expected polynomial values at the evaluation points
#     for i, a in zip(range(1, 201, 2), fft_result[1:201:2]):  # Verify only 100 points
#         # Verify that the evaluation at omega_x^i and omega_y^i matches the expected result
#         assert poly(pow(omega_x, i), pow(omega_y, i)) == a

def test_bivariate_polynomial_conversion():
    """
    Test the conversion between bivariate polynomial coefficients and construction.
    This test verifies:
    1. Creating a bivariate polynomial from coefficients
    2. Getting coefficients from the polynomial
    3. Reconstructing the polynomial from obtained coefficients
    4. Verifying the reconstructed polynomial equals the original
    """
    field = ZR
    PolyBi = polynomials_over_bi(field)

    # Create a bivariate polynomial with known coefficients
    # f(x,y) = 1 + 2y + 3x + 4xy + 5x^2 + 6x^2y
    original_coeffs = [
        [field(1), field(2)],         # constant term and y term
        [field(3), field(4)],         # x term and xy term
        [field(5), field(6)]          # x^2 term and x^2y term
    ]
    
    # Create the original polynomial
    original_poly = PolyBi(original_coeffs)

    # Get the coefficients from the polynomial
    obtained_coeffs = original_poly.coeffs

    # Create a new polynomial from the obtained coefficients
    reconstructed_poly = PolyBi(obtained_coeffs)

    # Verify the coefficients are equal
    assert obtained_coeffs == original_coeffs, (
        f"Coefficient mismatch!\n"
        f"Original: {original_coeffs}\n"
        f"Obtained: {obtained_coeffs}"
    )

    # Verify the polynomials are equal by evaluating at several points
    test_points = [(field(i), field(j)) for i in range(3) for j in range(3)]
    for x, y in test_points:
        original_eval = original_poly(x, y)
        reconstructed_eval = reconstructed_poly(x, y)
        assert original_eval == reconstructed_eval, (
            f"Evaluation mismatch at x={x}, y={y}!\n"
            f"Original: {original_eval}\n"
            f"Reconstructed: {reconstructed_eval}"
        )

    # Test getting univariate polynomials at specific y values
    # f(x, 0) = 1 + 3x + 5x^2
    poly_at_y0 = original_poly.get_poly_x(0)
    expected_at_y0 = [field(1), field(3), field(5)]
    assert poly_at_y0.coeffs == expected_at_y0, (
        f"f(x,0) coefficient mismatch!\n"
        f"Expected: {expected_at_y0}\n"
        f"Got: {poly_at_y0.coeffs}"
    )

    # f(x, 1) = (1+2) + (3+4)x + (5+6)x^2
    poly_at_y1 = original_poly.get_poly_x(1)
    expected_at_y1 = [field(3), field(7), field(11)]
    assert poly_at_y1.coeffs == expected_at_y1, (
        f"f(x,1) coefficient mismatch!\n"
        f"Expected: {expected_at_y1}\n"
        f"Got: {poly_at_y1.coeffs}"
    )

    print("✅ test_bivariate_polynomial_conversion passed.")

