from pathlib import Path
from unittest.mock import patch
import test_lab5 as fixtures
from test_lab5 import A, BETA, TEXT, P, ALPHA
import client
import cert
import elgamal
from errors import ClientError
import unittest

class DecryptionTests(unittest.TestCase):
    setUpClass = classmethod(fixtures.ClientTests.setUpClass.__func__)
    setUp = fixtures.ClientTests.setUp
    def test_received_key_roundtrip(self):
        (self.base/client.PRIVATE_KEY_FILENAME).write_text(str(A))
        (self.base/client.PUBLIC_KEY_FILENAME).write_text(str(BETA))
        source=self.base/'received.txt'
        blob=elgamal.encrypt_key_text(TEXT,cert.VerifiedCertificate('user',P,ALPHA,BETA))
        source.write_bytes(blob)
        with patch('client.get_certificate') as network:
            result=client.decrypt_file(source,report=lambda m:None)
        network.assert_not_called()
        self.assertEqual(result.parent,self.base/'results')
        self.assertEqual(result.read_bytes(),TEXT.encode()); self.assertEqual(source.read_bytes(),blob)
        with self.assertRaises(ClientError): client.decrypt_file(source,report=lambda m:None)
    def test_invalid_local_keys(self):
        with self.assertRaises(ClientError): client.decrypt_file(Path('missing.txt'),report=lambda m:None)
