"""Browser-interface handlers and workers, without opening a browser/server."""
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import client
import gui
from errors import ClientError

class BrowserTests(unittest.TestCase):
    def setUp(self):
        gui.EVENTS.clear(); gui.STATE['busy']=False
    def test_encrypt_worker(self):
        with patch('client.run_workflow',return_value=True) as run:
            gui.work('sender','recipient',False,None)
        self.assertEqual(run.call_args.args,('sender','recipient'))
        self.assertEqual(gui.EVENTS[-1],('done','Encryption complete.'))
        self.assertFalse(gui.STATE['busy'])
    def test_no_certificate_worker(self):
        with patch('client.run_workflow',return_value=False): gui.work('s','r',False,None)
        self.assertEqual(gui.EVENTS[-1],('done','No certificate found.'))
    def test_expected_error(self):
        with patch('client.run_workflow',side_effect=ClientError('network','Connection failed.')):
            gui.work('s','r',False,None)
        self.assertEqual(gui.EVENTS[-1][0],'error')
        self.assertFalse(gui.STATE['busy'])
    def test_secret_in_unexpected_error_not_exposed(self):
        with patch('client.run_workflow',side_effect=RuntimeError('private_secret')):
            gui.work('s','r',False,None)
        self.assertNotIn('private_secret',str(gui.EVENTS))
    def test_image_worker(self):
        with patch('gui.process_image', return_value=Path('results/photo.jpg.aes.enc')) as process:
            gui.work('','',False,None,(b'data','name','key',True))
        process.assert_called_once_with(b'data','name','key',True)
        self.assertEqual(gui.EVENTS[-1],('done','Image saved in results/photo.jpg.aes.enc.'))
    def test_image_encrypt_uses_usernames(self):
        replies, thread = self.request({'token':gui.TOKEN,'mode':'image_encrypt',
                                       'default':'sender','recipient':'recipient',
                                       'name':'photo.jpg','data':'ZGF0YQ==','key':'key'})
        self.assertTrue(replies[0][1]['ok'])
        self.assertEqual(thread.call_args.kwargs['args'][-1],
                         (b'data','photo.jpg','key',False,'recipient','sender'))
    def test_lab5_inbox_is_available(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder) / 'labclient'
            base.mkdir()
            inbox = Path(folder) / 'encrypted files from Perk'
            inbox.mkdir()
            with patch.object(client, 'BASE_DIR', base):
                self.assertEqual(gui.ta_dir(), inbox)
    def request(self,body,host='127.0.0.1:9999'):
        handler=object.__new__(gui.Handler)
        encoded=json.dumps(body).encode()
        handler.headers={'Host':host,'Content-Length':str(len(encoded))}
        handler.server=SimpleNamespace(server_address=('127.0.0.1',9999))
        handler.path='/start'; handler.rfile=io.BytesIO(encoded)
        replies=[]; handler._json=lambda obj,code=200: replies.append((code,obj))
        with patch('gui.threading.Thread') as thread:
            handler.do_POST()
        return replies,thread
    def test_host_and_token_required(self):
        for body,host in (({'token':gui.TOKEN},'other:9999'),({'token':'bad'},'127.0.0.1:9999')):
            replies,thread=self.request(body,host)
            self.assertEqual(replies[0][0],403); thread.assert_not_called()
    def test_invalid_mode_and_image_data(self):
        for body in ({'mode':'invalid'}, {'mode':'image_encrypt','data':'!!!'}):
            replies,thread=self.request(dict(body,token=gui.TOKEN))
            self.assertFalse(replies[0][1]['ok']); thread.assert_not_called()
    def test_busy_rejects_second_request(self):
        gui.STATE['busy']=True
        replies,thread=self.request({'token':gui.TOKEN,'mode':'test','default':'sender'})
        self.assertFalse(replies[0][1]['ok']); thread.assert_not_called()
    def test_valid_request_dispatch(self):
        replies,thread=self.request({'token':gui.TOKEN,'mode':'encrypt','default':'sender','recipient':'recipient'})
        self.assertTrue(replies[0][1]['ok']); thread.return_value.start.assert_called_once()
        self.assertEqual(thread.call_args.kwargs['args'][:3],('sender','recipient',False))
    def test_request_started_during_validation_is_not_duplicated(self):
        original=client.validate_username
        def racing_validation(*args,**kwargs):
            gui.STATE['busy']=True
            return original(*args,**kwargs)
        with patch('client.validate_username',side_effect=racing_validation):
            replies,thread=self.request({'token':gui.TOKEN,'mode':'encrypt','default':'sender','recipient':'recipient'})
        self.assertFalse(replies[0][1]['ok']); thread.assert_not_called()
