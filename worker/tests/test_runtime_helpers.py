import datetime as dt
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import ssl
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1] / 'runtime'
spec = importlib.util.spec_from_file_location('proxy', ROOT / 'egress_proxy.py')
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)


class HelperTests(unittest.TestCase):
    def secret(self):
        return json.dumps({'repository': 'example/alpha', 'token': 'synthetic-secret',
            'expires_at': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=30)).isoformat()})

    def helper(self, host='github.com', path='example/alpha.git', protocol='https', expired=False):
        secret = self.secret()
        if expired:
            d = json.loads(secret)
            d['expires_at'] = '2000-01-01T00:00:00Z'
            secret = json.dumps(d)
        text = f'protocol={protocol}\nhost={host}\npath={path}\n\n'
        with patch.object(Path, 'read_text', return_value=secret), patch.object(sys, 'argv', ['helper', 'get']), \
             patch.object(sys, 'stdin', io.StringIO(text)), redirect_stdout(io.StringIO()) as out:
            try:
                runpy.run_path(str(ROOT / 'git-credential-isolated'), run_name='__main__')
                code = 0
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def test_exact_repo_success(self):
        code, text = self.helper()
        self.assertEqual(code, 0)
        self.assertIn('password=synthetic-secret', text)

    def test_wrong_paths_and_hosts_and_expiry(self):
        for args in [{'path': 'example/beta.git'}, {'host': 'evil.invalid'}, {'protocol': 'http'},
                     {'path': ''}, {'path': 'example/alpha.git/../beta'}, {'expired': True}]:
            with self.subTest(args=args):
                code, text = self.helper(**args)
                self.assertEqual(code, 1)
                self.assertNotIn('synthetic-secret', text)

    def test_session_removes_inherited_tokens(self):
        with patch.dict(os.environ, {'GH_TOKEN': 'broad-host-token', 'GITHUB_TOKEN': 'other-broad-token'}), \
             patch.object(Path, 'read_text', side_effect=FileNotFoundError), \
             patch.object(sys, 'argv', ['session', 'fake-client']), patch.object(os, 'execvp') as execute:
            runpy.run_path(str(ROOT / 'agent-session'), run_name='__main__')
            self.assertNotIn('GH_TOKEN', os.environ)
            self.assertNotIn('GITHUB_TOKEN', os.environ)
            execute.assert_called_once_with('fake-client', ['fake-client'])

    def test_session_uses_scoped_file_only(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(Path, 'read_text', return_value=self.secret()), \
             patch.object(sys, 'argv', ['session', 'fake-client']), patch.object(os, 'execvp'):
            runpy.run_path(str(ROOT / 'agent-session'), run_name='__main__')
            self.assertEqual(os.environ['GH_TOKEN'], 'synthetic-secret')


def client_hello(host):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = ssl.create_default_context().wrap_bio(incoming, outgoing, server_side=False, server_hostname=host)
    try: client.do_handshake()
    except ssl.SSLWantReadError: pass
    return outgoing.read()


class ProxyTests(unittest.TestCase):
    def handle(self, authority, method='CONNECT', ip='93.184.216.34', sni=None):
        h = proxy.Proxy.__new__(proxy.Proxy)
        h.connection = Mock()
        h.rfile = io.BytesIO(f'{method} {authority} HTTP/1.1\r\n\r\n'.encode() + client_hello(sni or authority.split(':')[0]))
        h.wfile = io.BytesIO()
        upstream = Mock()
        upstream.__enter__ = Mock(return_value=upstream)
        upstream.__exit__ = Mock(return_value=False)
        with patch.object(proxy.socket, 'getaddrinfo', return_value=[(2, 1, 6, '', (ip, 443))]), \
             patch.object(proxy.socket, 'socket', return_value=upstream) as connect, \
             patch.object(proxy.select, 'select', return_value=([], [], [])):
            h.handle()
        self.forwarded = upstream.sendall.call_count
        return h.wfile.getvalue(), connect.call_count

    def test_tls_hostname_binding_and_fragmentation(self):
        wire = client_hello('api.openai.com')
        self.assertEqual(proxy.checked_client_hello(io.BytesIO(wire), 'api.openai.com'), wire)
        with self.assertRaises(ValueError): proxy.checked_client_hello(io.BytesIO(wire), 'api.anthropic.com')
        with self.assertRaises(ValueError): proxy.checked_client_hello(io.BytesIO(wire[:20]), 'api.openai.com')
        body=wire[5:]
        fragments=b''.join(b'\x16\x03\x03'+len(chunk).to_bytes(2,'big')+chunk for chunk in (body[:2],body[2:40],body[40:]))
        self.assertEqual(proxy.checked_client_hello(io.BytesIO(fragments), 'api.openai.com'), fragments)
        with self.assertRaises(ValueError): proxy.checked_client_hello(io.BytesIO(b'GET /'), 'api.openai.com')

    def test_mismatched_sni_never_forwarded(self):
        self.handle('api.openai.com:443', sni='evil.invalid')
        self.assertEqual(self.forwarded, 0)

    def test_trailing_handshake_bytes_refused(self):
        wire = client_hello('api.openai.com')
        body = wire[5:] + b'extra'
        altered = wire[:3] + len(body).to_bytes(2, 'big') + body
        with self.assertRaises(ValueError): proxy.checked_client_hello(io.BytesIO(altered), 'api.openai.com')

    def test_allowed_public_provider(self):
        output, connections = self.handle('api.openai.com:443')
        self.assertIn(b'200 Connection Established', output)
        self.assertEqual(connections, 1)

    def test_deny_unlisted_port_method_private_dns(self):
        for args in [('evil.invalid:443', 'CONNECT', '93.184.216.34'),
                     ('api.openai.com:80', 'CONNECT', '93.184.216.34'),
                     ('api.openai.com:443', 'GET', '93.184.216.34'),
                     ('api.openai.com:443', 'CONNECT', '127.0.0.1'),
                     ('api.openai.com:443', 'CONNECT', '169.254.169.254'),
                     ('api.openai.com:443', 'CONNECT', '10.0.0.5')]:
            with self.subTest(args=args):
                output, connections = self.handle(*args)
                self.assertIn(b'403 Forbidden', output)
                self.assertEqual(connections, 0)


if __name__ == '__main__':
    unittest.main()
