import re
import secrets

# Legacy IDs: two uppercase letters followed by four digits (e.g. ND3833).
LEGACY_PATTERN = re.compile(r"[A-Z]{2}[0-9]{4}")

# New IDs: CERT- plus four groups of five characters from the RFC 4648
# base32 alphabet (100 bits of randomness).
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
LONG_PATTERN = re.compile(r"CERT(-[A-Z2-7]{5}){4}")


def generate_certificate_id():
    """Return a new unguessable certificate ID."""
    groups = [
        "".join(secrets.choice(_ALPHABET) for _ in range(5))
        for _ in range(4)
    ]
    return "CERT-" + "-".join(groups)


def is_legacy_id(value):
    return isinstance(value, str) and bool(LEGACY_PATTERN.fullmatch(value))


def is_valid_certificate_id(value):
    """True for a legacy ID or a new long ID."""
    return isinstance(value, str) and (
        bool(LEGACY_PATTERN.fullmatch(value))
        or bool(LONG_PATTERN.fullmatch(value))
    )


def normalize_certificate_id(value):
    """Trim and uppercase user input; return None if it is not an ID."""
    if not isinstance(value, str):
        return None

    candidate = value.strip().upper()

    return candidate if is_valid_certificate_id(candidate) else None
