import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import client
from image_crypto import process_image
from errors import ClientError


class ImageTests(unittest.TestCase):
    def test_course_format(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw_key, nonce = bytes(range(32)), bytes(range(12))
        key = base64.b64encode(raw_key).decode()
        original = b"\xff\xd8\xff" + bytes(range(256))
        blob = nonce + AESGCM(raw_key).encrypt(nonce, original, None)
        with tempfile.TemporaryDirectory() as folder, patch.object(client, "BASE_DIR", Path(folder)):
            output = process_image(blob, "image.jpg.aes.enc", key, True)
            self.assertEqual(output.name, "decrypted_image.jpg")
            self.assertEqual(output.read_bytes(), original)
            before = set(output.parent.iterdir())
            with self.assertRaises(ClientError):
                process_image(blob[:-1] + bytes([blob[-1] ^ 1]), "image.jpg.aes.enc", key, True)
            self.assertEqual(set(output.parent.iterdir()), before)

    def test_roundtrip_and_authentication(self):
        key = base64.b64encode(bytes(range(32))).decode()
        original = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4
        with tempfile.TemporaryDirectory() as folder, patch.object(client, "BASE_DIR", Path(folder)):
            encrypted = process_image(original, "photo.png", key, False, "recipient", "sender")
            second = process_image(original, "photo.png", key, False, "recipient", "sender")
            self.assertEqual(encrypted.name, "recipient_sender_photo.png.aes.enc")
            self.assertEqual(second.name, "recipient_sender_photo_2.png.aes.enc")
            self.assertNotEqual(encrypted, second)
            self.assertNotEqual(encrypted.read_bytes(), second.read_bytes())
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            blob = encrypted.read_bytes()
            self.assertEqual(AESGCM(bytes(range(32))).decrypt(blob[:12], blob[12:], None), original)
            recovered = process_image(encrypted.read_bytes(), encrypted.name, key, True)
            self.assertEqual(recovered.read_bytes(), original)
            before = set(recovered.parent.iterdir())
            changed = bytearray(encrypted.read_bytes()); changed[-1] ^= 1
            for blob, badkey in ((bytes(changed), key), (encrypted.read_bytes(), base64.b64encode(bytes(32)).decode())):
                with self.assertRaises(ClientError):
                    process_image(blob, "photo.enc", badkey, True)
            self.assertEqual(set(recovered.parent.iterdir()), before)

    def test_legacy_envelope_still_decrypts(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        raw_key, nonce = bytes(range(32)), bytes(range(12))
        key = base64.b64encode(raw_key).decode()
        name = b"photo.png"
        header = b"LAB4IMG1" + len(name).to_bytes(2, "big") + name
        blob = header + nonce + AESGCM(raw_key).encrypt(nonce, b"original", header)
        with tempfile.TemporaryDirectory() as folder, patch.object(client, "BASE_DIR", Path(folder)):
            output = process_image(blob, "old-format.enc", key, True)
            self.assertEqual(output.name, "decrypted_photo.png")
            self.assertEqual(output.read_bytes(), b"original")
