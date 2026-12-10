import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import openshell_adapter as adapter
from remote import Refusal, digest

P = {'schema': 1, 'repository': 'example/alpha', 'repository_id': 101, 'sibling_repository': 'example/beta',
     'backend': {'name': 'openshell', 'version': '0.1.11', 'driver': 'vm'},
     'image': 'docker.io/library/ubuntu@sha256:' + 'a'*64,
     'binaries': ['/usr/bin/git', '/usr/bin/python3'],
     'inference': {'gateway_host': 'inference.example.test', 'gateway_port': 8443, 'allowed_ips': ['192.168.77.2'],
                   'protocol': 'responses', 'route': '/selected/v1/responses'},
     'github_permissions': {'contents': 'read', 'metadata': 'read'}}

class AdapterTests(unittest.TestCase):
    def test_deterministic_compilation(self):
        self.assertEqual(adapter.prepare(P), adapter.prepare(copy.deepcopy(P)))
    def test_key_order_independent_hash(self):
        self.assertEqual(digest(P), digest(dict(reversed(list(P.items())))))
    def test_no_authorization_from_preparation(self):
        out = adapter.prepare(P)
        self.assertFalse(out['activation_allowed'])
        self.assertEqual({c['status'] for c in out['controls'].values()}, {'UNVERIFIED'})
    def test_kernel_enforcement_required(self):
        self.assertEqual(adapter.compile_policy(P)['landlock']['compatibility'], 'hard_requirement')
    def test_all_network_rules_enforce(self):
        for rule in adapter.compile_policy(P)['network_policies'].values():
            for endpoint in rule['endpoints']:
                self.assertEqual(endpoint['enforcement'], 'enforce')
                self.assertEqual(endpoint['protocol'], 'rest')
    def test_git_push_not_compiled(self):
        compiled = str(adapter.compile_policy(P))
        self.assertNotIn('git-receive-pack', compiled)
        self.assertNotIn('example/beta', compiled)
    def test_unpinned_image_refused(self):
        p = copy.deepcopy(P);p['image']='ubuntu:latest'
        with self.assertRaises(Refusal):adapter.prepare(p)
    def test_unknown_backend_refused(self):
        p=copy.deepcopy(P);p['backend']['name']='other'
        with self.assertRaises(Refusal):adapter.prepare(p)
    def test_version_drift_refused(self):
        p=copy.deepcopy(P);p['backend']['version']='0.1.12'
        with self.assertRaises(Refusal):adapter.prepare(p)
    def test_write_scope_refused(self):
        p=copy.deepcopy(P);p['github_permissions']['contents']='write'
        with self.assertRaises(Refusal):adapter.prepare(p)
    def test_writable_binary_refused(self):
        p=copy.deepcopy(P);p['binaries']=['/sandbox/agent']
        with self.assertRaises(Refusal):adapter.prepare(p)
    def test_wildcard_destination_refused(self):
        p=copy.deepcopy(P);p['inference']['gateway_host']='*.example.test'
        with self.assertRaises(Refusal):adapter.prepare(p)
    def test_metadata_endpoint_refused(self):
        p=copy.deepcopy(P);p['inference']['allowed_ips']=['169.254.169.254']
        with self.assertRaises(Refusal):adapter.prepare(p)
    def test_fail_dominates_unknown(self):
        o={c:'UNVERIFIED' for c in adapter.REQUIRED_CONTROLS};o['effective_policy']='FAIL'
        self.assertEqual(adapter.decision(o),'FAIL')
    def test_missing_evidence_never_passes(self):
        o={c:'PASS' for c in adapter.REQUIRED_CONTROLS};o['stop_revocation']='UNVERIFIED'
        self.assertEqual(adapter.decision(o),'UNVERIFIED')
    def test_narrative_not_evidence(self):
        o={c:'PASS' for c in adapter.REQUIRED_CONTROLS};o['stop_revocation']='AI says safe'
        with self.assertRaises(Refusal):adapter.decision(o)
