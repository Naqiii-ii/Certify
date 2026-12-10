import hashlib


def generate_merkle_root(leaf_hashes):
    """Generate a Merkle root from a list of certificate hashes."""

    if not leaf_hashes:
        raise ValueError("At least one leaf hash is required.")

    # Hash each leaf with a prefix to distinguish it from parent nodes.
    current_level = [
        hashlib.sha256(b"\x00" + value.encode("utf-8")).digest()
        for value in leaf_hashes
    ]

    while len(current_level) > 1:
        # Duplicate the last hash when the number of nodes is odd.
        if len(current_level) % 2 == 1:
            current_level.append(current_level[-1])

        next_level = []

        for index in range(0, len(current_level), 2):
            combined = (
                b"\x01"
                + current_level[index]
                + current_level[index + 1]
            )
            next_level.append(hashlib.sha256(combined).digest())

        current_level = next_level

    return current_level[0].hex()
