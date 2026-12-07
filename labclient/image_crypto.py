"""Authenticated image encryption without conversion or recompression."""
import secrets
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from aeskey import decode_key_text
from errors import ClientError
import client

MAGIC = b"LAB4IMG1"
MAX_BYTES = 20 * 1024 * 1024


def process_image(data: bytes, filename: str, key_text: str, decrypt=False,
                  recipient_name: str = "", sender_name: str = "") -> Path:
    key = decode_key_text(key_text.strip())
    if not data or len(data) > MAX_BYTES + 1024:
        raise ClientError("input", "Select an image or encrypted image of at most 20 MiB.")
    if decrypt:
        try:
            if not data.startswith(MAGIC):
                # Course format: nonce(12) || ciphertext || tag(16), no AAD.
                if len(data) < 28:
                    raise ValueError
                plain = AESGCM(key).decrypt(data[:12], data[12:], None)
                name = Path(filename.replace("\\", "/")).name
                name = name.removesuffix(".aes.enc") if name.endswith(".aes.enc") else name.removesuffix(".enc")
            else:
                length = int.from_bytes(data[8:10], "big")
                end = 10 + length
                if not 1 <= length <= 255 or len(data) < end + 28:
                    raise ValueError
                name = data[10:end].decode("utf-8")
                plain = AESGCM(key).decrypt(data[end:end+12], data[end+12:], data[:end])
            if not name or any(c in name for c in '/\\:') or name in (".", ".."):
                raise ValueError
            name = "decrypted_" + name
        except (ValueError, UnicodeError, InvalidTag):
            raise ClientError("decryption", "Wrong AES key, damaged file, or unsupported encrypted-image format.") from None
    else:
        name = Path(filename.replace("\\", "/")).name
        if not name or len(name.encode("utf-8")) > 255 or ":" in name or len(data) > MAX_BYTES:
            raise ClientError("input", "Invalid image filename or image exceeds 20 MiB.")
        recipient_name = client.validate_username(recipient_name, recipient=True)
        sender_name = client.validate_username(sender_name)
        nonce = secrets.token_bytes(12)
        plain = nonce + AESGCM(key).encrypt(nonce, data, None)
        name = f"{recipient_name}_{sender_name}_{name}.aes.enc"
    directory = client.results_directory()
    output = directory / name
    number = 2
    while output.exists():
        if not decrypt:
            original = Path(filename.replace("\\", "/")).name
            stem, suffix = Path(original).stem, Path(original).suffix
            output = directory / f"{recipient_name}_{sender_name}_{stem}_{number}{suffix}.aes.enc"
        else:
            output = directory / f"{Path(name).stem}_{number}{Path(name).suffix}"
        number += 1
    client._write_new_files((("image output", output, plain),))
    return output
