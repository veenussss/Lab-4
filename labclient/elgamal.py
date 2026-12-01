"""El Gamal arithmetic and the exact eleven-line ciphertext format."""

import base64
import binascii
import secrets

from aeskey import decode_key_text
from cert import VerifiedCertificate
from errors import ClientError


def _in_range(value, low, high):
    return type(value) is int and low <= value <= high


def encrypt_chunk(x, p, alpha, beta) -> tuple[int, int]:
    if not _in_range(p, 3, 2**32 - 1) or not _in_range(alpha, 2, p - 1):
        raise ClientError("input", "Invalid El Gamal parameters.")
    if not _in_range(x, 1, p - 1) or not _in_range(beta, 1, p - 1):
        raise ClientError("input", "Invalid plaintext chunk or public key.")
    b = secrets.randbelow(p - 1) + 1
    if not _in_range(b, 1, p - 1):
        raise ClientError("input", "Invalid random exponent.")
    sigma = pow(alpha, b, p)  # sigma is y1, the public value sent with y2.
    delta = pow(beta, b, p)   # Shared mask; never serialize this value or b.
    y2 = (delta * x) % p
    return sigma, y2


def encrypt_key_text(text: str, recipient: VerifiedCertificate) -> bytes:
    decode_key_text(text)
    message = text.encode("ascii")
    lines = []
    for offset in range(0, 44, 4):
        x = int.from_bytes(message[offset:offset + 4], "big")
        sigma, y2 = encrypt_chunk(x, recipient.p, recipient.alpha, recipient.beta)
        pair = sigma.to_bytes(4, "big") + y2.to_bytes(4, "big")
        lines.append(base64.b64encode(pair) + b"\r\n")
    return b"".join(lines)


def decrypt_key_text(blob: bytes, p: int, a: int) -> str:
    """Local testing helper; successful parsing is not ciphertext authentication."""
    try:
        if not _in_range(p, 3, 2**32 - 1) or not _in_range(a, 1, p - 1):
            raise ValueError
        lines = blob.split(b"\r\n")
        if len(blob) != 154 or len(lines) != 12 or lines[-1] != b"":
            raise ValueError
        recovered = bytearray()
        for line in lines[:-1]:
            pair = base64.b64decode(line, validate=True)
            if len(line) != 12 or len(pair) != 8 or base64.b64encode(pair) != line:
                raise ValueError
            sigma = int.from_bytes(pair[:4], "big")
            y2 = int.from_bytes(pair[4:], "big")
            if not 1 <= sigma < p or not 0 <= y2 < p:
                raise ValueError
            delta = pow(sigma, a, p)
            x = (pow(delta, -1, p) * y2) % p
            recovered.extend(x.to_bytes(4, "big"))
        text = recovered.decode("ascii")
        decode_key_text(text)
        return text
    except (ValueError, UnicodeError, binascii.Error, OverflowError, ClientError):
        raise ClientError("self_test", "Invalid ciphertext or recovered key text.") from None
