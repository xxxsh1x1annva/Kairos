import pytest
from Kairos.crypto.field import GF, GFElement
from Kairos.crypto.polynomial import polynomials_over
from Kairos.util.serilization import Serial
from Kairos.crypto.polynomial_bi import polynomials_over_bi
from random import randint

@pytest.fixture
def random_elements(galois_field):
    polynomial = polynomials_over(galois_field)
    poly = polynomial.random(2)
    return [poly(i) for i in range(10)]



def test_serialize_deserialize_multiple_elements(galois_field):
    from Kairos.util.serilization import Serial
    from Kairos.crypto.field import GFElement

    sr = Serial(galois_field)
    num_tests = 10000
    max_elements_per_test = 10 

    for trial in range(num_tests):
        num_elements = randint(1, max_elements_per_test)
        original_elements = [galois_field.random() for _ in range(num_elements)]

        data = sr.serialize_fs_GFElement(original_elements)
        result = sr.deserialize_fs_GFElement(data)

        assert result == original_elements, (
            f"Trial {trial} failed:\n"
            f"Original: {original_elements}\n"
            f"Decoded:  {result}"
        )



def test_deserialize_with_invalid_length(galois_field):
    sr = Serial(galois_field)

    # 生成一个元素并序列化
    element = galois_field.random()
    data = sr.serialize_fs_GFElement([element])

    # 获取单个元素字节长度
    poly = polynomials_over(galois_field).random(1)
    element_size = len(poly(0).to_bytes())

    # 构造非法长度的数据（截断）
    invalid_data = data[:-1]  # remove one byte → not divisible by element size
    assert len(invalid_data) % element_size != 0, "Test data is still valid, should be invalid"

    with pytest.raises(AssertionError, match="data_bytes length is not a multiple of element size"):
        sr.deserialize_fs_GFElement(invalid_data)

    # 构造非法：多出半个元素长度
    extra = data + b'\x00' * (element_size // 2)
    with pytest.raises(AssertionError):
        sr.deserialize_fs_GFElement(extra)





def test_serialize_deserialize_polynomial_bi(galois_field):
    """
    Test serialization and deserialization of a bivariate polynomial.
    """
    PolyBi = polynomials_over_bi(galois_field)
    sr = Serial(galois_field)

    # Define a sample bivariate polynomial: f(x, y) = 1 + 2y + 3x + 4xy
    p = PolyBi([[1, 2], [3, 4]])

    # Serialize
    data = sr.serialize_polynomial_bi(p)

    # Deserialize
    p2 = sr.deserialize_polynomial_bi(data, PolyBi)

    assert p2.coeffs == p.coeffs, f"Deserialization mismatch:\nExpected: {p.coeffs}\nGot: {p2.coeffs}"


def test_serialize_deserialize_empty_polynomial_bi(galois_field):
    """
    Test serialization of an empty bivariate polynomial (edge case).
    """
    PolyBi = polynomials_over_bi(galois_field)
    sr = Serial(galois_field)

    p = PolyBi([])  # Zero polynomial
    data = sr.serialize_polynomial_bi(p)
    p2 = sr.deserialize_polynomial_bi(data, PolyBi)

    assert p2.coeffs == [], "Empty polynomial serialization/deserialization failed"

def test_serialize_deserialize_polynomial(galois_field):
    sr = Serial(galois_field)
    Polynomial = polynomials_over(galois_field)

    for deg in range(0, 10):  # test degrees 0 to 9
        original_poly = Polynomial.random(deg)

        data = sr.serialize_polynomial(original_poly)
        reconstructed = sr.deserialize_polynomial(data, Polynomial)

        assert original_poly.coeffs == reconstructed.coeffs, (
            f"Mismatch at degree {deg}:\n"
            f"Original: {original_poly.coeffs}\n"
            f"Reconstructed: {reconstructed.coeffs}"
        )

def test_serialize_zero_polynomial(galois_field):
    sr = Serial(galois_field)
    Polynomial = polynomials_over(galois_field)

    zero_poly = Polynomial([galois_field(0)] * 4)
    data = sr.serialize_polynomial(zero_poly)
    p2 = sr.deserialize_polynomial(data, Polynomial)

    assert p2.coeffs == zero_poly.coeffs, "Zero polynomial serialization failed"

def test_serialize_polynomial_constant_only(galois_field):
    sr = Serial(galois_field)
    Polynomial = polynomials_over(galois_field)

    const_poly = Polynomial([galois_field.random()])
    data = sr.serialize_polynomial(const_poly)
    p2 = sr.deserialize_polynomial(data, Polynomial)

    assert p2.coeffs == const_poly.coeffs, "Constant polynomial serialization failed"

def test_serialize_deserialize_int_set():
    sr = Serial(None)  # 不需要 field

    sets_to_test = [
        set(),
        {1},
        {42, 7, 19},
        {0, 2**8 - 1, 2**16 - 1},
        {randint(0, 2**32 - 1) for _ in range(100)},
    ]

    for original_set in sets_to_test:
        data = sr.serialize_int_set(original_set)
        restored = sr.deserialize_int_set(data)
        assert restored == original_set, (
            f"Failed for set: {original_set}\n"
            f"Restored: {restored}"
        )

def deserialize_int_set(self, b):
    if len(b) < 2:
        raise ValueError("Byte stream too short for header")

    n = int.from_bytes(b[:2], "big")
    expected_len = 2 + n * 4
    if len(b) != expected_len:
        raise ValueError(f"Invalid byte length: expected {expected_len}, got {len(b)}")

    return {int.from_bytes(b[2 + i * 4 : 2 + (i + 1) * 4], "big") for i in range(n)}