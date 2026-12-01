"""Generate and validate the printable AES key used as El Gamal plaintext."""

import base64
import binascii
import secrets

from errors import ClientError


def decode_key_text(text: str) -> bytes:
    """Accept only canonical standard base64 of a 32-byte AES key."""
    try:
        encoded = text.encode("ascii")
        raw = base64.b64decode(encoded, validate=True)
        if len(encoded) != 44 or len(raw) != 32 or base64.b64encode(raw) != encoded:
            raise ValueError
        return raw
    except (AttributeError, UnicodeError, ValueError, binascii.Error):
        raise ClientError("input", "Invalid AES key text format.") from None


def generate_aes_key() -> tuple[bytes, str]:
    raw = secrets.token_bytes(32)
    return raw, base64.b64encode(raw).decode("ascii")
