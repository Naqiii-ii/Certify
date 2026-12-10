import pytest

from certify.security.merkle import generate_merkle_root


def test_merkle_root_is_generated():
    root = generate_merkle_root(["hash1", "hash2", "hash3"])

    assert isinstance(root, str)
    assert len(root) == 64


def test_same_data_generates_same_root():
    hashes = ["hash1", "hash2", "hash3"]

    assert generate_merkle_root(hashes) == generate_merkle_root(hashes)


def test_changed_data_generates_different_root():
    first = generate_merkle_root(["hash1", "hash2"])
    second = generate_merkle_root(["hash1", "changed"])

    assert first != second


def test_empty_list_is_rejected():
    with pytest.raises(ValueError):
        generate_merkle_root([])


def test_single_leaf():
    root = generate_merkle_root(["hash1"])

    assert len(root) == 64
