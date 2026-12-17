import hashlib
import hmac
import secrets


# Number of PBKDF2 iterations.
# This deliberately makes password/key hashing expensive.
PBKDF2_ITERATIONS = 600_000

SALT_BYTES = 32


def generate_api_key() -> str:
    """
    Generate a cryptographically secure API key.
    """

    return secrets.token_urlsafe(48)


def hash_api_key(api_key: str) -> str:
    """
    Hash an API key using PBKDF2-HMAC-SHA256.

    Stored format:

        iterations$salt$hash
    """

    salt = secrets.token_bytes(SALT_BYTES)

    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        api_key.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )

    return (
        f"{PBKDF2_ITERATIONS}$"
        f"{salt.hex()}$"
        f"{derived_key.hex()}"
    )


def verify_api_key(
    api_key: str,
    stored_hash: str,
) -> bool:
    """
    Verify an API key against its stored PBKDF2 hash.
    """

    try:

        iterations, salt_hex, hash_hex = stored_hash.split("$")

        iterations = int(iterations)

        salt = bytes.fromhex(salt_hex)

        expected_hash = bytes.fromhex(hash_hex)

        actual_hash = hashlib.pbkdf2_hmac(
            "sha256",
            api_key.encode("utf-8"),
            salt,
            iterations,
        )

        return hmac.compare_digest(
            actual_hash,
            expected_hash,
        )

    except (ValueError, TypeError):

        return False