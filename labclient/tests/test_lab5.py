"""Core regression tests. Private keys and outputs are synthetic/temporary."""
import base64
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import aeskey
import cert
import client
import elgamal
import protocol
from errors import ClientError

ROOT = Path(__file__).resolve().parents[1]
P, ALPHA, A = 4294967291, 1000005, 1234567
BETA = pow(ALPHA, A, P)
TEXT = base64.b64encode(bytes(range(32))).decode()

def ca_bytes(key):
    return b'p = 4294967291\nalpha = 1000005\n' + key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

def signed_certificate(key, username='recipient', p=P, alpha=ALPHA, beta=BETA):
    signed = (f'prime number basis = {p}\r\nprimitive element = {alpha}\r\nusername = {username}\r\nuser public key = {beta}\r\n' + '-'*40 + '\r\n').encode()
    sig = key.sign(signed, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    return signed + base64.b64encode(sig) + b'\r\n'

def frame(header, payload=b''):
    header = json.dumps(header).encode() if isinstance(header, dict) else header
    return struct.pack('>I', len(header)) + header + payload

class FakeSocket:
    def __init__(self, data): self.data, self.sent, self.closed = data, b'', False
    def __enter__(self): return self
    def __exit__(self, *args): self.closed = True
    def settimeout(self, timeout): self.timeout = timeout
    def sendall(self, data): self.sent += data
    def recv(self, n):
        part = self.data[:min(n, 3)]
        self.data = self.data[len(part):]
        return part

class CoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ca = cert.CAInfo(P, ALPHA, cls.signer.public_key())

    def test_course_certificate(self):
        text = (ROOT.parent/'crypto_message_spec_v3.md').read_text(encoding='utf-8')
        sample = text.split('### 13.5 Test certificate')[1].split('```')[1].strip()
        raw = ('\r\n'.join(sample.splitlines())+'\r\n').encode()
        self.assertEqual(cert.verify_certificate(raw, 'mperkin2', cert.load_ca_info(ROOT/client.CA_INFO_FILENAME)).beta, 1034503561)

    def test_certificate_format(self):
        raw = signed_certificate(self.signer)
        for bad in (raw[:-2], raw+b'\r\n', raw.replace(b'\r\n',b'\n'), b'\xef\xbb\xbf'+raw, raw.replace(b'-'*40,b'-'*39)):
            with self.subTest(length=len(bad)), self.assertRaises(ClientError) as error:
                cert.verify_certificate(bad, 'recipient', self.ca)
            self.assertEqual(error.exception.category, 'certificate_format')

    def test_signature_tampering(self):
        raw = signed_certificate(self.signer).replace(b'recipient', b'recipienT')
        with self.assertRaises(ClientError) as error: cert.verify_certificate(raw,'recipient',self.ca)
        self.assertEqual(error.exception.category, 'certificate_signature')

    def test_signed_invalid_fields(self):
        for fields, category in (({'username':'other'},'certificate_username'),({'alpha':2},'certificate_parameters'),({'beta':0},'certificate_key'),({'beta':P},'certificate_key')):
            with self.subTest(category=category), self.assertRaises(ClientError) as error:
                cert.verify_certificate(signed_certificate(self.signer,**fields),'recipient',self.ca)
            self.assertEqual(error.exception.category,category)

    def test_ca_configuration(self):
        good = ca_bytes(self.ca.rsa_public_key)
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'ca.txt'; path.write_bytes(good)
            self.assertEqual(cert.load_ca_info(path).p,P)
            for bad in (good+b'p = 4\n',good.replace(b'1000005',b'1'),b'bad PEM',good.replace(b'4294967291',b'-1')):
                path.write_bytes(bad)
                with self.assertRaises(ClientError): cert.load_ca_info(path)

    def test_arithmetic_vector(self):
        with patch('elgamal.secrets.randbelow',return_value=2):
            self.assertEqual(elgamal.encrypt_chunk(7,23,5,8),(10,19))
        self.assertEqual(pow(pow(10,6,23),-1,23)*19%23,7)

    def test_key_generation(self):
        raw,text=aeskey.generate_aes_key()
        self.assertEqual(len(raw),32); self.assertEqual(len(text),44)
        self.assertEqual(aeskey.decode_key_text(text),raw)

    def test_full_roundtrip_and_draws(self):
        recipient=cert.VerifiedCertificate('test',P,ALPHA,BETA)
        with patch('elgamal.secrets.randbelow',side_effect=range(11)) as draws:
            blob=elgamal.encrypt_key_text(TEXT,recipient)
        self.assertEqual(draws.call_count,11); self.assertEqual(len(blob),154)
        self.assertEqual(elgamal.decrypt_key_text(blob,P,A),TEXT)
        for i,line in enumerate(blob.split(b'\r\n')[:-1]):
            pair=base64.b64decode(line,validate=True)
            self.assertEqual(len(pair),8)
            self.assertEqual(int.from_bytes(pair[:4],'big'),pow(ALPHA,i+1,P))

    def test_invalid_crypto_input(self):
        for text in (TEXT+'\n','!'*44,TEXT[:-1]):
            with self.assertRaises(ClientError): aeskey.decode_key_text(text)
        for x in (0,P):
            with self.assertRaises(ClientError): elgamal.encrypt_chunk(x,P,ALPHA,BETA)
        with self.assertRaises(ClientError): elgamal.decrypt_key_text(b'invalid',P,A)

class ProtocolTests(unittest.TestCase):
    def call(self,data):
        sock=FakeSocket(data)
        with patch('protocol.socket.create_connection',return_value=sock):
            try: return protocol.get_certificate('test',8080,'default','recipient'),sock
            finally: self.assertTrue(sock.closed)

    def test_fragmented_response_and_request(self):
        payload=b'certificate bytes'
        result,sock=self.call(frame({'type':'certificate_result','payload_len':len(payload)},payload))
        self.assertEqual(result,payload)
        self.assertEqual(struct.unpack('>I',sock.sent[:4])[0],len(sock.sent)-4)
        self.assertEqual(json.loads(sock.sent[4:])['cert_username'],'recipient')

    def test_zero_read(self): self.assertEqual(protocol.recv_exact(FakeSocket(b''),0),b'')

    def test_invalid_headers_and_lengths(self):
        bad=[struct.pack('>I',0),struct.pack('>I',1001),frame(b'[]'),frame(b'\xff'),frame(b'{')]
        bad += [frame({'payload_len':n}) for n in (-1,True,1.5,'2',1048577)]
        for data in bad:
            with self.subTest(data=data),self.assertRaises(ClientError): self.call(data)

    def test_truncation(self):
        data=frame({'type':'certificate_result','payload_len':3},b'abc')
        for cut in (0,2,8,len(data)-1):
            with self.subTest(cut=cut),self.assertRaises(ClientError): self.call(data[:cut])

    def test_missing_certificate_and_error(self):
        self.assertIsNone(self.call(frame({'type':'error','detail':'no certificate for that user'}))[0])
        with self.assertRaises(ClientError): self.call(frame({'type':'error','detail':'error processing request'}))

    def test_network_failure(self):
        for error in (TimeoutError(),ConnectionResetError()):
            with patch('protocol.socket.create_connection',side_effect=error),self.assertRaises(ClientError):
                protocol.get_certificate('test',8080,'u','r')

class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.signer=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    def setUp(self):
        folder=tempfile.TemporaryDirectory(); self.addCleanup(folder.cleanup)
        self.base=Path(folder.name)
        context=patch.object(client,'BASE_DIR',self.base); context.start(); self.addCleanup(context.stop)
        (self.base/client.CA_INFO_FILENAME).write_bytes(ca_bytes(self.signer.public_key()))
    def run_client(self,self_test=False,raw=None):
        recipient='sender' if self_test else 'recipient'
        raw=signed_certificate(self.signer,username=recipient) if raw is None else raw
        with patch('client.get_certificate',return_value=raw):
            return client.run_workflow('sender',recipient,self_test=self_test,report=lambda m:None)
    def test_named_outputs_and_repeated_runs(self):
        self.run_client(); self.run_client()
        results=self.base/'results'
        for suffix in ('','_2'):
            key=(results/f'recipient_sender_AES_key{suffix}.txt').read_bytes()
            blob=(results/f'recipient_sender_AES_enc_key{suffix}.txt').read_bytes()
            self.assertEqual(elgamal.decrypt_key_text(blob,P,A).encode(),key)
        self.assertEqual(len(list(results.iterdir())),5)
    def test_self_test(self):
        (self.base/client.PRIVATE_KEY_FILENAME).write_text(str(A))
        (self.base/client.PUBLIC_KEY_FILENAME).write_text(str(BETA))
        self.assertTrue(self.run_client(True))
    def test_bad_certificate_cannot_generate_key(self):
        with patch('client.generate_aes_key') as generate,self.assertRaises(ClientError):
            self.run_client(raw=b'bad certificate')
        generate.assert_not_called()
        self.assertEqual(len(list((self.base/'results').iterdir())),1)
    def test_missing_certificate(self):
        with patch('client.get_certificate',return_value=None):
            self.assertFalse(client.run_workflow('sender','recipient',report=lambda m:None))
        self.assertFalse((self.base/'results').exists())
    def test_cli_help_and_exclusivity(self):
        with redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
            self.assertEqual(client.main(['--help']),0)
            self.assertEqual(client.main(['--recipient','x','--self-test']),2)
    def test_username_validation(self):
        self.assertEqual(client.validate_username(' A.b '),'A.b')
        for value in ('','a.b','a b','../x','x'*33):
            with self.assertRaises(ClientError): client.validate_username(value,recipient=True)
    def test_existing_files_preserved(self):
        first,second=self.base/'one',self.base/'two'; first.write_bytes(b'original')
        with self.assertRaises(ClientError): client.write_outputs(first,b'new',second,b'new')
        self.assertEqual(first.read_bytes(),b'original'); self.assertFalse(second.exists())
    def test_create_failure_cleans_up(self):
        first,second=self.base/'one',self.base/'two'; original=Path.open
        def controlled(path,*args,**kwargs):
            if path==second: raise PermissionError
            return original(path,*args,**kwargs)
        with patch.object(Path,'open',controlled),self.assertRaises(ClientError):
            client.write_outputs(first,b'new',second,b'new')
        self.assertFalse(first.exists()); self.assertFalse(second.exists())
