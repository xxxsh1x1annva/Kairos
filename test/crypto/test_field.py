import pytest
import operator
from pytest import raises
from Kairos.crypto.field import GF, FieldsNotIdentical, GFElement


def test_bool():
    from adkg.field import GF

    field1 = GF(17)
    assert bool(field1(23))
    assert not bool(field1(0))


def test_multiple_fields():
    field1 = GF(17)
    field2 = GF(7)
    assert field1.modulus == 17
    assert field2.modulus == 7


def test_invalid_operations_on_fields():
    field1, field2 = GF(17), GF(7)
    operators = [
        operator.add,
        operator.sub,
        operator.mul,
        operator.truediv,
        operator.floordiv,
        operator.eq,
    ]
    for op in operators:
        with pytest.raises(FieldsNotIdentical):
            op(field1(2), field2(3))


def test_sqrt(galois_field):
    field = galois_field
    for _ in range(100):
        num = galois_field.random()
        if pow(num, (field.modulus - 1) // 2) == 1:
            root = num.sqrt()
            assert root * root == num
        else:
            with raises(AssertionError):
                root = num.sqrt()


def test_singleton_pattern():
    gf_1 = GF(19)
    gf_2 = GF(19)
    assert gf_1 is gf_2
    assert gf_1.modulus == 19
    assert gf_2.modulus == 19
    assert gf_1 is GF(19)
    assert GF(19).modulus == 19

def test_gfe_to_from_bytes(galois_field):
    F = galois_field

    # 测试几个不同的值，包括边界情况
    test_values = [0, 1, 42, 2**128, F.modulus - 1]

    for val in test_values:
        element = F(val)
        b = element.to_bytes()
        restored = GFElement.from_bytes(b, F)

        assert isinstance(b, bytes)
        assert isinstance(restored, GFElement)
        assert restored.field == F
        assert restored == element