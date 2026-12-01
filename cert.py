"""Load the local trust anchor and verify course certificates byte for byte."""

import base64
import binascii
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from errors import ClientError


@dataclass(frozen=True, repr=False)
class CAInfo:
    p: int
    alpha: int
    rsa_public_key: rsa.RSAPublicKey


@dataclass(frozen=True, repr=False)
class VerifiedCertificate:
    username: str
    p: int
    alpha: int
    beta: int


def load_ca_info(path: Path) -> CAInfo:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        raise ClientError("configuration", "Cannot read the CA information file.") from None
    except UnicodeError:
        raise ClientError("configuration", "Invalid CA information file encoding.") from None

    try:
        values = []
        for name in ("p", "alpha"):
            entries = re.findall(rf"^[ \t]*{name}[ \t]*=(.*)$", text, re.MULTILINE)
            if len(entries) != 1 or not re.fullmatch(r"[ \t]*[0-9]+[ \t]*", entries[0]):
                raise ValueError
            values.append(int(entries[0]))
        p, alpha = values
        if not 2 < p < 2**32 or not 1 < alpha < p:
            raise ValueError
        begin, end = "-----BEGIN PUBLIC KEY-----", "-----END PUBLIC KEY-----"
        if text.count(begin) != 1 or text.count(end) != 1:
            raise ValueError
        block = re.search(re.escape(begin) + r".*?" + re.escape(end), text, re.DOTALL)
        if block is None:
            raise ValueError
        key = serialization.load_pem_public_key(block.group().encode("ascii"))
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048:
            raise ValueError
    except (ValueError, UnicodeError, UnsupportedAlgorithm):
        raise ClientError("configuration", "Malformed or ambiguous CA information.") from None
    return CAInfo(p, alpha, key)


def verify_certificate(raw: bytes, requested_username: str, ca: CAInfo) -> VerifiedCertificate:
    # Check 1: signed fields are parsed, but never trusted before all checks pass.
    try:
        raw.decode("ascii")
        lines = raw.split(b"\r\n")
        if len(lines) != 7 or lines[-1] != b"":
            raise ValueError
        if any(not line or b"\r" in line or b"\n" in line for line in lines[:6]):
            raise ValueError
        patterns = (
            rb"prime number basis = ([0-9]+)",
            rb"primitive element = ([0-9]+)",
            rb"username = ([A-Za-z0-9_-]{1,32})",
            rb"user public key = ([0-9]+)",
        )
        matches = [re.fullmatch(pattern, line) for pattern, line in zip(patterns, lines)]
        if not all(matches) or lines[4] != b"-" * 40:
            raise ValueError
        p, alpha, username, beta = [match.group(1) for match in matches]
        p, alpha, beta = int(p), int(alpha), int(beta)
        username = username.decode("ascii")
    except (ValueError, UnicodeError):
        raise ClientError("certificate_format", "Certificate format check failed.") from None

    # Check 2: retain the exact original signed bytes, including divider CRLF.
    signed = b"\r\n".join(lines[:5]) + b"\r\n"
    try:
        if len(lines[5]) != 344:
            raise ValueError
        signature = base64.b64decode(lines[5], validate=True)
        if len(signature) != 256:
            raise ValueError
        ca.rsa_public_key.verify(
            signature, signed,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    except (ValueError, binascii.Error, InvalidSignature, UnsupportedAlgorithm):
        raise ClientError("certificate_signature", "Certificate signature check failed.") from None

    # Checks 3-5: a valid signature alone does not establish the requested binding.
    if username != requested_username:
        raise ClientError("certificate_username", "Certificate username check failed.")
    if p != ca.p or alpha != ca.alpha:
        raise ClientError("certificate_parameters", "Certificate parameter check failed.")
    if not 1 <= beta <= p - 1:
        raise ClientError("certificate_key", "Certificate public-key range check failed.")
    return VerifiedCertificate(username, p, alpha, beta)
