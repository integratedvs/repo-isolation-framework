import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import remote
import framework

POLICY = {'version': 1, 'repositories': ['example/alpha'], 'required_checks': {'example/alpha': []},
          'review_count': 1, 'require_code_owner_review': True}

class Fake:
    def __init__(self):
        self.rules = []
        self.perms = {'default_workflow_permissions': 'write', 'can_approve_pull_request_reviews': True}
        self.calls = []
        self.id = 10
        self.actor = 1
        self.fail = None
        self.ineffective = False
    def pages(self, path, key=None):
        if '/rules/branches/' in path:
            return [] if self.ineffective else [dict(r, ruleset_id=s['id']) for s in self.rules for r in s['rules']]
        if '/rulesets?' in path:
            return copy.deepcopy(self.rules)
        return []
    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if self.fail == method:
            raise remote.Refusal('synthetic response loss')
        if path == '/user':
            return {'id': self.actor, 'login': 'operator'}
        if path == '/repos/example/alpha':
            return {'id': self.id, 'full_name': 'example/alpha', 'visibility': 'private', 'default_branch': 'main', 'permissions': {'admin': True}}
        if path.endswith('/actions/permissions/workflow'):
            if method == 'PUT':
                self.perms = copy.deepcopy(body)
                return None
            return copy.deepcopy(self.perms)
        if path.endswith('/rulesets') and method == 'POST':
            rule = dict(copy.deepcopy(body), id=123, source='example/alpha', source_type='Repository')
            self.rules.append(rule)
            return copy.deepcopy(rule)
        if '/rulesets/' in path:
            return copy.deepcopy(next(r for r in self.rules if r['id'] == int(path.rsplit('/', 1)[1])))
        if '/branches/' in path:
            return {'commit': {'sha': 'a' * 40}}
        if '/contents/.github/workflows' in path:
            return []
        raise AssertionError((method, path))
    def writes(self):
        return [x for x in self.calls if x[0] != 'GET']

class RemoteTests(unittest.TestCase):
    def plan(self, api=None, p=None):
        api = api or Fake()
        p = p or copy.deepcopy(POLICY)
        return api, remote.make_plan(p, remote.inventory(api, p), now=100)
    def test_plan_read_only(self):
        api, plan = self.plan()
        self.assertEqual(len(plan['operations']), 2)
        self.assertFalse(api.writes())
        self.assertTrue(plan['gaps'])
    def test_apply_and_idempotence(self):
        api, plan = self.plan()
        records = []
        report = remote.apply_plan(api, plan, remote.digest(plan), records.append, now=101)
        self.assertTrue(report['baseline_verified'])
        self.assertFalse(report['complete_isolation'])
        self.assertEqual(len(api.writes()), 2)
        self.assertFalse(remote.make_plan(POLICY, remote.inventory(api, POLICY))['operations'])
        self.assertEqual(records[-1]['event'], 'complete')
    def test_wrong_approval_no_writes(self):
        api, p = self.plan()
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, 'wrong', lambda _: None, now=101)
        self.assertFalse(api.writes())
    def test_expired_no_writes(self):
        api, p = self.plan()
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=4000)
        self.assertFalse(api.writes())
    def test_future_no_writes(self):
        api, p = self.plan()
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=99)
        self.assertFalse(api.writes())
    def test_tampered_operation_rejected_even_if_rehashed(self):
        api, p = self.plan()
        p['operations'][0]['path'] = '/repos/example/other/rulesets'
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=101)
        self.assertFalse(api.writes())
    def test_identity_drift(self):
        api, p = self.plan()
        api.id = 22
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=101)
        self.assertFalse(api.writes())
    def test_actor_drift(self):
        api, p = self.plan()
        api.actor = 2
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=101)
        self.assertFalse(api.writes())
    def test_configuration_drift(self):
        api, p = self.plan()
        api.perms['default_workflow_permissions'] = 'read'
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=101)
        self.assertFalse(api.writes())
    def test_existing_foreign_rules_preserved(self):
        api = Fake()
        other = dict(remote.rule_body(POLICY, 'example/alpha'), id=12, name='human-rule', source='example/alpha', source_type='Repository')
        api.rules.append(copy.deepcopy(other))
        api, p = self.plan(api)
        remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=101)
        self.assertEqual(api.rules[0], other)
    def test_conflicting_managed_rule_refused(self):
        api = Fake()
        rule = dict(remote.rule_body(POLICY, 'example/alpha'), id=123, source='example/alpha', source_type='Repository')
        rule['bypass_actors'] = [{'actor_type': 'Integration', 'actor_id': 1, 'bypass_mode': 'always'}]
        api.rules.append(rule)
        with self.assertRaises(remote.Refusal):
            self.plan(api)
        self.assertFalse(api.writes())
    def test_inherited_name_not_adopted(self):
        api = Fake()
        api.rules.append(dict(remote.rule_body(POLICY, 'example/alpha'), id=123, source='example', source_type='Organization'))
        with self.assertRaises(remote.Refusal):
            self.plan(api)
    def test_lost_response_no_retry(self):
        api, p = self.plan()
        api.fail = 'POST'
        log = []
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), log.append, now=101)
        self.assertEqual(len(api.writes()), 1)
        self.assertEqual(log[-1]['event'], 'unconfirmed')
    def test_second_write_failure_no_rollback(self):
        api, p = self.plan()
        api.fail = 'PUT'
        with self.assertRaises(remote.Refusal):
            remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=101)
        self.assertEqual(len(api.rules), 1)
        self.assertFalse(any(x[0] == 'DELETE' for x in api.calls))
    def test_config_without_effective_rules_fails(self):
        api, p = self.plan()
        api.ineffective = True
        report = remote.apply_plan(api, p, remote.digest(p), lambda _: None, now=101)
        self.assertFalse(report['baseline_verified'])
    def test_explicit_app_bound_check(self):
        p = copy.deepcopy(POLICY)
        p['required_checks']['example/alpha'] = [{'context': 'test', 'integration_id': 99}]
        _, plan = self.plan(p=p)
        rules = plan['operations'][0]['body']['rules']
        self.assertEqual(rules[-1]['parameters']['required_status_checks'][0]['integration_id'], 99)
    def test_unbound_check_refused(self):
        p = copy.deepcopy(POLICY)
        p['required_checks']['example/alpha'] = [{'context': 'test', 'integration_id': None}]
        with self.assertRaises(remote.Refusal):
            self.plan(p=p)
    def test_no_zero_reviews(self):
        p = copy.deepcopy(POLICY)
        p['review_count'] = 0
        with self.assertRaises(remote.Refusal):
            remote.validate_policy(p)
    def test_repo_path_injection(self):
        for name in ['example/../other', 'example/x?token=bad', 'example/..', 'https://evil.test/x', 'example/x\n']:
            p = copy.deepcopy(POLICY)
            p['repositories'] = [name]
            with self.assertRaises(remote.Refusal):
                remote.validate_policy(p)
    def test_workflow_triage_flags(self):
        text = '''on: pull_request_target
permissions: write-all
jobs:
  test:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
      - run: echo ${{ secrets.SHARED }} ${{ github.event.issue.title }}
'''
        self.assertEqual(remote.workflow_findings(text), ['expression-injection-review', 'privileged-trigger', 'secret-consumer', 'self-hosted-runner', 'unpinned-action-or-reusable-workflow', 'write-permissions'])
    def test_pinned_action(self):
        self.assertFalse(remote.workflow_findings('uses: actions/checkout@' + 'a' * 40))
    def test_audit_does_not_certify(self):
        report = remote.audit(Fake(), POLICY)
        self.assertFalse(report['complete_isolation'])
        self.assertTrue(report['repositories']['example/alpha']['review_required'])
    def test_worker_write_refused_before_process(self):
        with self.assertRaises(remote.Refusal):
            framework.main(['worker', '--', '--state', '/private/state', '--apply', 'refresh', 'example/alpha', '--write'])
    def test_private_output_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d).resolve() / 'receipt.json'
            remote.write_new(p, {'ok': True})
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                remote.write_new(p, {})
    def test_token_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d).resolve() / 'key'
            p.write_text('synthetic')
            p.chmod(0o600)
            q = Path(d).resolve() / 'link'
            q.symlink_to(p)
            with self.assertRaises(remote.Refusal):
                remote.private_file(q)
    def test_world_readable_token_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d).resolve() / 'key'
            p.write_text('synthetic')
            p.chmod(0o644)
            with self.assertRaises(remote.Refusal):
                remote.private_file(p)
    def test_pagination_all_pages(self):
        api = object.__new__(remote.GitHub)
        calls = []
        def request(method, path):
            calls.append(path)
            return list(range(100)) if path.endswith('&page=1') else [101]
        api.request = request
        self.assertEqual(len(api.pages('/items')), 101)
        self.assertEqual(len(calls), 2)
    def test_pagination_limit_refuses_truncation(self):
        api = object.__new__(remote.GitHub)
        api.request = lambda *args: list(range(100))
        with self.assertRaises(remote.Refusal):
            api.pages('/items')
    def test_redirect_disabled(self):
        self.assertIsNone(remote.NoRedirect().redirect_request(None, None, None, None, None, None))

if __name__ == '__main__':
    unittest.main()
