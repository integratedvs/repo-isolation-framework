import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import gateway
import remote

class GatewayTests(unittest.TestCase):
    def body(self, protocol):
        return {'model': 'approved-model', **({'input': 'hello'} if protocol == 'responses' else {'messages': [{'role': 'user', 'content': 'hello'}], **({'max_tokens': 32} if protocol == 'messages' else {})})}
    def test_three_protocols_are_model_independent(self):
        for protocol in gateway.ROUTES:
            output = gateway.normalize(protocol, self.body(protocol), ['approved-model'], 64)
            self.assertEqual(output['model'], 'approved-model')
    def test_unsupported_model(self):
        with self.assertRaises(remote.Refusal):
            gateway.normalize('responses', self.body('responses'), ['other-model'], 64)
    def test_account_resources_denied(self):
        for key in ('previous_response_id', 'conversation', 'mcp_servers', 'container', 'file_id', 'connectors'):
            body = dict(self.body('responses'), **{key: 'forbidden'})
            with self.assertRaises(remote.Refusal):
                gateway.normalize('responses', body, ['approved-model'], 64)
    def test_hosted_tools_denied(self):
        for tool in ('web_search', 'file_search', 'code_interpreter', 'mcp', 'computer_use'):
            body = dict(self.body('responses'), tools=[{'type': tool}])
            with self.assertRaises(remote.Refusal):
                gateway.normalize('responses', body, ['approved-model'], 64)
    def test_local_function_tool_allowed(self):
        body = dict(self.body('responses'), tools=[{'type': 'function', 'name': 'read_local', 'parameters': {'type': 'object'}}])
        self.assertEqual(gateway.normalize('responses', body, ['approved-model'], 64)['tools'], body['tools'])
    def test_output_budget(self):
        with self.assertRaises(remote.Refusal):
            gateway.normalize('responses', dict(self.body('responses'), max_output_tokens=65), ['approved-model'], 64)
    def test_storage_denied(self):
        with self.assertRaises(remote.Refusal):
            gateway.normalize('responses', dict(self.body('responses'), store=True), ['approved-model'], 64)
    def test_media_and_file_reference_denied(self):
        for kind in ('input_file', 'input_image', 'item_reference'):
            with self.assertRaises(remote.Refusal):
                gateway.normalize('responses', {'model': 'approved-model', 'input': [{'type': kind, 'id': 'other'}]}, ['approved-model'], 64)
    def config(self, root):
        return {'schema': 1, 'listen': '127.0.0.1', 'port': 8443, 'certificate': 'fixture', 'tls_key': 'fixture', 'sessions_dir': str(root),
                'providers': {'chosen': {'protocol': 'responses', 'origin': 'https://inference.example.test', 'key_file': 'fixture',
                                         'auth_header': 'bearer', 'models': ['approved-model'], 'max_output_tokens': 64}}}
    def test_provider_origin_rebinding_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            config = self.config(root)
            gateway.issue_session(config, 'example/alpha', 'chosen', 60, 2, root / 'delivery.json')
            token = remote.read_json(root / 'delivery.json')['gateway_token']
            changed = copy.deepcopy(config)
            changed['providers']['chosen']['origin'] = 'https://different.example.test'
            broker = gateway.Broker(changed, transport=lambda *_: self.fail('Must not forward'))
            with self.assertRaises(remote.Refusal):
                broker.request(token, '/chosen/v1/responses', self.body('responses'))
    def test_budget_and_revocation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            config = self.config(root)
            session = gateway.issue_session(config, 'example/alpha', 'chosen', 60, 2, root / 'delivery.json')
            token = remote.read_json(root / 'delivery.json')['gateway_token']
            calls = []
            broker = gateway.Broker(config, transport=lambda *x: calls.append(x) or ('application/json', b'{}'))
            broker.request(token, '/chosen/v1/responses', self.body('responses'))
            gateway.revoke_session(config, session['session_id'])
            with self.assertRaises(remote.Refusal):
                broker.request(token, '/chosen/v1/responses', self.body('responses'))
            self.assertEqual(len(calls), 1)
    def test_cross_provider_and_non_inference_paths(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); config = self.config(root)
            gateway.issue_session(config, 'example/alpha', 'chosen', 60, 2, root / 'delivery.json')
            token = remote.read_json(root / 'delivery.json')['gateway_token']
            broker = gateway.Broker(config, transport=lambda *_: self.fail('Must not forward'))
            for route in ('/other/v1/responses', '/chosen/v1/files', '/chosen/v1/responses?x=1', '//chosen/v1/responses', '/chosen/v1/../files'):
                with self.assertRaises(remote.Refusal):
                    broker.request(token, route, self.body('responses'))
    def test_no_provider_keys_in_delivery(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve(); config = self.config(root)
            gateway.issue_session(config, 'example/alpha', 'chosen', 60, 2, root / 'delivery.json')
            delivery = remote.read_json(root / 'delivery.json')
            self.assertEqual(set(delivery), {'session_id', 'repo', 'provider', 'expires_at', 'gateway_token'})
    def test_public_or_wildcard_listener_denied(self):
        for address in ('0.0.0.0', '8.8.8.8'):
            cfg = self.config(Path('/private/fixture')); cfg['listen'] = address
            with self.assertRaises(remote.Refusal):
                gateway.validate_config(cfg)
    def test_non_tls_upstream_denied(self):
        cfg = self.config(Path('/private/fixture'))
        cfg['providers']['chosen']['origin'] = 'http://inference.example.test'
        with self.assertRaises(remote.Refusal):
            gateway.validate_config(cfg)
