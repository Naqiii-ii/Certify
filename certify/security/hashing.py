import hashlib


def calculate_hash(data):
    """Calculate the SHA-256 hash of bytes or text."""
    if isinstance(data, str):
        data = data.encode("utf-8")

    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes or string.")

    return hashlib.sha256(data).hexdigest()


def calculate_file_hash(file_path):
    """Calculate the SHA-256 hash of a file."""
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()
