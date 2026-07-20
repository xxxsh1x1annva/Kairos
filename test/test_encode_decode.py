
from Kairos.distribute.encode import encode, decode, merkle_tree, get_merkle_branch, merkle_verify, hash

import pytest

def test_encode_and_build_merkle():
    k = 3
    n = 5
    message = b"Test message for encoding and Merkle tree."
    
    stripes = encode(k, n, message)
    assert len(stripes) == n
    assert all(isinstance(block, bytes) for block in stripes)

    tree = merkle_tree(stripes)
    assert isinstance(tree, list)
    assert tree[1]  
    root = tree[1]

    index = 2
    branch = get_merkle_branch(index, tree)
    assert isinstance(branch, list)

    is_valid = merkle_verify(n, stripes[index], root, branch, index)
    assert is_valid

def test_merkle_fail_on_tampered_data():
    k = 3
    n = 4
    data = b"Another message for Merkle testing."
    stripes = encode(k, n, data)
    tree = merkle_tree(stripes)
    root = tree[1]

    tampered = bytearray(stripes[1])
    tampered[0] ^= 0x01  
    tampered = bytes(tampered)

    branch = get_merkle_branch(1, tree)
    is_valid = merkle_verify(n, tampered, root, branch, 1)
    assert not is_valid


def test_encode_decode():
    k = 3
    n = 5
    message = b"Hello, zfec erasure coding!"
    stripes = encode(k, n, message)
    assert len(stripes) == n
    partial_stripes = stripes[:k] + [None] * (n - k)
    recovered = decode(k, n, partial_stripes)
    assert recovered == message

def test_non_consecutive_blocks():
    k = 3
    n = 5
    message = b"Test with non-consecutive stripes"
    stripes = encode(k, n, message)
    partial_stripes = [None, stripes[1], None, stripes[3], stripes[4]]
    recovered = decode(k, n, partial_stripes)
    assert recovered == message

