import copy
import datetime as dt
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import repo_agent as r


def response(data=None, code=0, error=b''):
    return types.SimpleNamespace(returncode=code, stdout=json.dumps(data).encode() if data is not None else b'', stderr=error)


class FakeDocker:
    """Stateful fixture only: never invokes a Docker executable or network."""
    def __init__(self):
        self.objects = {'volume': {}, 'network': {}, 'container': {}, 'image': {
            'pilot-agent:test': {'Id': 'sha256:fixture'}}}
        self.calls = []

    def __call__(self, *args, input=None, check=True, timeout=120):
        self.calls.append((args, input))
        if args[0] == 'info':
            return response({'ID': 'fixture-daemon', 'OSType': 'linux', 'ServerVersion': '29.0.0'})
        if len(args) > 1 and args[1] == 'inspect':
            values = [self.objects[args[0]].get(n) for n in args[2:]]
            return response(values) if all(v is not None for v in values) else response(code=1, error=b'No such object')
        if args[:3] == ('network', 'ls', '-q'):
            return types.SimpleNamespace(returncode=0, stdout='\n'.join(self.objects['network']).encode(), stderr=b'')
        def options(flag):
            return [args[i + 1] for i, a in enumerate(args[:-1]) if a == flag]
        labels = dict(x.split('=', 1) for x in options('--label'))
        if args[:2] == ('volume', 'create'):
            self.objects['volume'][args[-1]] = {'Labels': labels, 'Driver': 'local', 'Options': None}
        elif args[:2] == ('network', 'create'):
            self.objects['network'][args[-1]] = {'Labels': labels, 'Internal': '--internal' in args,
                'Driver': 'bridge', 'IPAM': {'Config': [{'Subnet': options('--subnet')[0]}]}}
        elif args[:2] == ('network', 'connect'):
            self.objects['container'][args[3]]['NetworkSettings']['Networks'][args[2]] = {}
        elif args[0] == 'create':
            name = options('--name')[0]
            proxy = name.endswith('-proxy')
            mounts = []
            for mount in options('--mount'):
                fields = dict(x.split('=', 1) for x in mount.split(','))
                mounts.append({'Type': fields['type'], 'Name': fields['src'], 'Destination': fields['dst']})
            self.objects['container'][name] = {
                'Image': 'sha256:fixture', 'Config': {'Labels': labels, 'User': options('--user')[0],
                    'Cmd': ['python3', '/opt/egress_proxy.py'] if proxy else ['sleep', 'infinity'],
                    'Entrypoint': [], 'Env': options('-e')},
                'HostConfig': {'ReadonlyRootfs': '--read-only' in args, 'CapDrop': options('--cap-drop'),
                    'CapAdd': [], 'SecurityOpt': options('--security-opt'), 'PortBindings': {},
                    'Tmpfs': dict(x.split(':', 1) for x in options('--tmpfs'))},
                'Mounts': mounts, 'NetworkSettings': {'Networks': {options('--network')[0]: {}}},
                'State': {'Running': False}}
        elif args[0] == 'start':
            self.objects['container'][args[1]]['State']['Running'] = True
        elif args[0] == 'run':
            assert '--network' in args and 'none' in args  # setup only, no agent code
        elif args[0] == 'exec':
            return response()
        elif args[:2] == ('rm', '-f'):
            for name in args[2:]:
                del self.objects['container'][name]
        else:
            raise AssertionError('Unexpected fake Docker command: ' + str(args))
        return response()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / 'state'
        r.initialize(self.state, 'pilot-context', 'pilot', 'pilot-agent:test', '10.231.0.0/16')
        self.ctl = r.Controller(self.state)
        self.ctl.c.update(daemon_id='fixture-daemon', image_id='sha256:fixture',
            repositories={'example/alpha': {'id': 101, 'private': True}, 'example/beta': {'id': 102, 'private': True}})
        self.key = Path(self.temp.name) / 'synthetic.pem'
        self.key.write_text('NOT A REAL SIGNING KEY')
        self.key.chmod(0o600)
        self.ctl.c['issuers'] = {'example': {'app_id': 42, 'key_path': str(self.key)}}
        self.ctl.persist()
        self.fake = FakeDocker()
        self.ctl.docker = self.fake

    def start(self):
        return self.ctl.start('example/alpha')


class ConfigTests(Fixture):
    def test_native_windows_stops_before_state_or_commands(self):
        absent = Path(self.temp.name) / 'windows-state'
        with patch.object(r.sys, 'platform', 'win32'), patch.object(subprocess, 'run', side_effect=AssertionError('external effect')):
            with self.assertRaisesRegex(RuntimeError, 'WINDOWS.md'):
                r.main(['--state', str(absent), '--apply', 'init', '--context', 'pilot-context', '--namespace', 'pilot'])
        self.assertFalse(absent.exists())

    def test_plan_has_no_effect(self):
        absent = Path(self.temp.name) / 'absent'
        with patch.object(subprocess, 'run', side_effect=AssertionError('external execution')), redirect_stdout(io.StringIO()) as out:
            r.main(['--state', str(absent), 'init', '--context', 'pilot-context', '--namespace', 'pilot'])
        self.assertFalse(absent.exists())
        self.assertTrue(json.loads(out.getvalue())['plan_only'])

    def test_init_private_and_no_overwrite(self):
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.state / 'config.json').stat().st_mode & 0o777, 0o600)
        with self.assertRaises(RuntimeError):
            r.initialize(self.state, 'pilot-context', 'pilot', 'pilot-agent:test', '10.231.0.0/16')

    def test_default_context_rejected(self):
        self.ctl.c['context'] = 'default'
        with self.assertRaises(RuntimeError): r.validate(self.ctl.c)

    def test_duplicate_id_rejected(self):
        self.ctl.c['repositories']['example/beta']['id'] = 101
        with self.assertRaises(RuntimeError): r.validate(self.ctl.c)

    def test_repository_url_rejected(self):
        with self.assertRaises(RuntimeError): r.repo_name('https://github.com/example/alpha')

    def test_public_config_rejected(self):
        (self.state / 'config.json').chmod(0o644)
        with self.assertRaises(RuntimeError): r.Controller(self.state)

    def test_public_key_directory_rejected(self):
        directory = Path(self.temp.name) / 'public-key-directory'
        directory.mkdir(mode=0o755)
        key = directory / 'synthetic-key'
        key.write_text('SYNTHETIC')
        key.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'directory'): r.secure_key(key)

    def test_key_symlink_rejected(self):
        link = Path(self.temp.name) / 'link'
        link.symlink_to(self.key)
        with self.assertRaises(RuntimeError): r.secure_file(link)

    def test_allocator_overlap_null_ipv6_exhaustion(self):
        nets = [{'IPAM': {'Config': None}}, {'IPAM': {'Config': [{'Subnet': 'fd00::/64'}, {'Subnet': '10.231.0.0/24'}]}}]
        self.assertEqual(r.free_subnet('10.231.0.0/16', nets), '10.231.1.0/28')
        with self.assertRaises(RuntimeError): r.free_subnet('10.231.0.0/24', nets)

    def test_docker_environment_override_removed(self):
        real = r.Controller(self.state)
        with patch.dict(os.environ, {'DOCKER_HOST': 'tcp://wrong', 'DOCKER_CONTEXT': 'wrong', 'DOCKER_CONFIG': '/wrong', 'DOCKER_API_VERSION': 'wrong', 'DOCKER_DEFAULT_PLATFORM': 'wrong'}), patch.object(subprocess, 'run', return_value=response()) as run:
            real.docker('info')
        argv = run.call_args.args[0]
        self.assertEqual(argv[:3], ['docker', '--context', 'pilot-context'])
        self.assertNotIn('DOCKER_HOST', run.call_args.kwargs['env'])
        for key in ('DOCKER_CONTEXT', 'DOCKER_CONFIG', 'DOCKER_API_VERSION', 'DOCKER_DEFAULT_PLATFORM'):
            self.assertNotIn(key, run.call_args.kwargs['env'])


class RuntimeTests(Fixture):
    def test_shared_namespaces_and_weakened_security_refused(self):
        self.start()
        original = self.fake.objects['container']['pilot-101']
        changes = [
            {'PidMode': 'container:sibling'}, {'IpcMode': 'container:sibling'},
            {'UTSMode': 'host'}, {'UsernsMode': 'host'}, {'CgroupnsMode': 'host'},
            {'SecurityOpt': ['no-new-privileges', 'seccomp=unconfined']},
            {'SecurityOpt': ['no-new-privileges', 'apparmor=unconfined']},
            {'DeviceRequests': [{'Capabilities': [['gpu']]}]},
        ]
        for change in changes:
            with self.subTest(change=change):
                obj = copy.deepcopy(original)
                obj['HostConfig'].update(change)
                with self.assertRaises(RuntimeError): self.ctl.check_container(obj, 'example/alpha')

    def test_actual_docker_missing_resource_messages(self):
        for kind, name, error in [
            ('volume', 'pilot-work', b'Error response from daemon: get pilot-work: no such volume'),
            ('network', 'pilot-net', b'Error response from daemon: network pilot-net not found'),
            ('container', 'pilot-agent', b'Error response from daemon: No such container: pilot-agent'),
        ]:
            with self.subTest(kind=kind):
                self.ctl.docker = lambda *a, **kw: response(code=1, error=error)
                self.assertIsNone(self.ctl.inspect(kind, name))

    def test_stop_uses_trusted_ledger_not_worker(self):
        self.start()
        self.ctl.remember('example/alpha', {'token': 'synthetic-recorded', 'expires_at': '2099-01-01T00:00:00Z'})
        self.fake.calls.clear()
        with patch.object(r, 'api', return_value=(204, None)) as revoke:
            result = self.ctl.stop('example/alpha')
        revoke.assert_called_once_with('/installation/token', 'synthetic-recorded', 'DELETE')
        self.assertEqual(result['recorded_tokens_invalidated'], 1)
        self.assertFalse(any(args[0] == 'exec' for args, _ in self.fake.calls))
        self.assertEqual(self.ctl.ledger()['example/alpha'], [])

    def test_stop_invalidates_all_recorded_refreshes(self):
        self.start()
        for token in ('synthetic-first', 'synthetic-second'):
            self.ctl.remember('example/alpha', {'token': token, 'expires_at': '2099-01-01T00:00:00Z'})
        self.assertEqual((self.state / 'issued-tokens.json').stat().st_mode & 0o777, 0o600)
        with patch.object(r, 'api', side_effect=[(401, None), (204, None)]) as revoke:
            result = self.ctl.stop('example/alpha')
        self.assertEqual([call.args[1] for call in revoke.call_args_list], ['synthetic-first', 'synthetic-second'])
        self.assertEqual(result['recorded_tokens_invalidated'], 2)

    def test_ambiguous_revocation_stops_containers_and_retains_records(self):
        self.start()
        self.ctl.remember('example/alpha', {'token': 'synthetic-recorded', 'expires_at': '2099-01-01T00:00:00Z'})
        with patch.object(r, 'api', return_value=(403, None)):
            result = self.ctl.stop('example/alpha')
        self.assertTrue(result['revocation_pending'])
        self.assertNotIn('pilot-101', self.fake.objects['container'])
        self.assertEqual(len(self.ctl.ledger()['example/alpha']), 1)

    def test_stop_works_with_drifted_and_stopped_worker(self):
        self.start()
        obj = self.fake.objects['container']['pilot-101']
        obj['State']['Running'] = False
        obj['HostConfig']['Privileged'] = True
        result = self.ctl.stop('example/alpha')
        self.assertFalse(result['revocation_pending'])
        self.assertNotIn('pilot-101', self.fake.objects['container'])

    def test_stop_refuses_foreign_ownership(self):
        self.start()
        self.fake.objects['container']['pilot-101']['Config']['Labels'] = {}
        result = self.ctl.stop('example/alpha')
        self.assertFalse(result['containment_confirmed'])
        self.assertFalse(result['revocation_pending'])
        self.assertIn('pilot-101', self.fake.objects['container'])
        self.assertNotIn('pilot-101-proxy', self.fake.objects['container'])

    def test_stop_rm_timeout_still_revokes(self):
        self.start()
        self.ctl.remember('example/alpha', {'token': 'synthetic-recorded', 'expires_at': '2099-01-01T00:00:00Z'})
        original = self.ctl.docker
        def docker(*args, **kwargs):
            if args[0] == 'rm': raise subprocess.TimeoutExpired('docker', 15)
            return original(*args, **kwargs)
        self.ctl.docker = docker
        with patch.object(r, 'api', return_value=(204, None)) as revoke:
            result = self.ctl.stop('example/alpha')
        self.assertFalse(result['containment_confirmed'])
        self.assertFalse(result['revocation_pending'])
        revoke.assert_called_once()

    def test_stop_busy_lock_still_contains(self):
        self.start()
        with patch.object(self.ctl, 'lock', side_effect=RuntimeError('busy')):
            result = self.ctl.stop('example/alpha')
        self.assertFalse(result['containment_confirmed'])
        self.assertTrue(result['containment_observed_before_lock'])
        self.assertTrue(result['revocation_pending'])
        self.assertNotIn('pilot-101', self.fake.objects['container'])

    def test_lock_timeout_is_bounded(self):
        with patch.object(r.fcntl, 'flock', side_effect=BlockingIOError), patch.object(r.time, 'monotonic', side_effect=[0, 4]):
            with self.assertRaisesRegex(RuntimeError, 'lock busy'):
                with self.ctl.lock(timeout=3): pass

    def test_network_outside_pool_refused(self):
        self.start()
        self.fake.objects['network']['pilot-101-internal']['IPAM']['Config'] = [{'Subnet': '192.168.90.0/28'}]
        with self.assertRaises(RuntimeError): self.ctl.check('example/alpha')

    def test_http_protocol_error_is_sanitized(self):
        with patch.object(r.urllib.request, 'build_opener') as opener:
            opener.return_value.open.side_effect = r.http.client.BadStatusLine('sensitive response')
            with self.assertRaisesRegex(RuntimeError, '^GitHub request failed: transport; retain token ledger and retry stop$'):
                r.api('/installation/token', 'synthetic', 'DELETE')

    def test_engine_version_gate(self):
        for version in ('25.0.0', '26.0.0-rc1', 'unknown'):
            with self.subTest(version=version):
                self.ctl.docker = lambda *a, **k: response({'ID': 'fixture-daemon', 'OSType': 'linux', 'ServerVersion': version})
                with self.assertRaises(RuntimeError): self.ctl.runtime()
                self.ctl.runtime(version_gate=False)

    def test_missing_ledger_refuses_credential_issue(self):
        (self.state / 'issued-tokens.json').unlink()
        with patch.object(self.ctl, 'check'), patch.object(self.ctl, 'mint') as mint:
            with self.assertRaises(RuntimeError): self.ctl.refresh('example/alpha')
        mint.assert_not_called()

    def test_start_repeat_preserves_resources(self):
        self.start()
        before = copy.deepcopy(self.fake.objects)
        self.start()
        self.assertEqual(before, self.fake.objects)
        self.assertEqual(len(before['network']), 2)

    def test_two_repositories_have_distinct_storage_networks(self):
        self.start()
        self.ctl.start('example/beta')
        self.assertEqual(len(self.fake.objects['volume']), 4)
        self.assertEqual(len(self.fake.objects['network']), 4)
        subnets = [n['IPAM']['Config'][0]['Subnet'] for n in self.fake.objects['network'].values()]
        self.assertEqual(len(set(subnets)), 4)

    def test_foreign_volume_refused(self):
        self.fake.objects['volume']['pilot-101-work'] = {'Labels': {}, 'Driver': 'local'}
        with self.assertRaises(RuntimeError): self.start()
        self.assertFalse(self.fake.objects['container'])

    def test_network_drift_refused(self):
        self.start()
        self.fake.objects['network']['pilot-101-internal']['Internal'] = False
        with self.assertRaises(RuntimeError): self.ctl.check('example/alpha')

    def test_daemon_drift_refused_before_mutation(self):
        self.ctl.c['daemon_id'] = 'wrong'
        with self.assertRaises(RuntimeError): self.start()
        self.assertFalse(self.fake.objects['volume'])

    def test_image_drift_refused(self):
        self.fake.objects['image']['pilot-agent:test']['Id'] = 'sha256:wrong'
        with self.assertRaises(RuntimeError): self.start()

    def test_container_drift_cases(self):
        self.start()
        original = self.fake.objects['container']['pilot-101']
        mutations = [
            lambda x: x['Config'].update(User='0'),
            lambda x: x['HostConfig'].update(Privileged=True),
            lambda x: x['HostConfig'].update(ReadonlyRootfs=False),
            lambda x: x['HostConfig'].update(CapAdd=['SYS_ADMIN']),
            lambda x: x['HostConfig'].update(SecurityOpt=[]),
            lambda x: x['HostConfig'].update(PortBindings={'80/tcp': [{}]}),
            lambda x: x['Mounts'].append({'Type': 'bind', 'Destination': '/host'}),
            lambda x: x['Mounts'][0].update(Name='sibling-work'),
            lambda x: x['NetworkSettings']['Networks'].update(bridge={}),
            lambda x: x['HostConfig']['Tmpfs'].update({'/run/credentials': 'rw'}),
            lambda x: x['Config']['Env'].append('GH_TOKEN=synthetic'),
            lambda x: x['Config'].update(Cmd=['unreviewed']),
            lambda x: x['HostConfig'].update(Runtime='other'),
            lambda x: x['HostConfig'].update(Sysctls={'net.ipv4.ip_forward': '1'}),
            lambda x: x['HostConfig'].update(VolumesFrom=['sibling']),
            lambda x: x['HostConfig'].update(ExtraHosts=['egress:203.0.113.9']),
            lambda x: x['HostConfig'].update(Dns=['203.0.113.9']),
            lambda x: x['HostConfig'].update(NetworkMode='host'),
            lambda x: x['Mounts'].append({'Type': 'tmpfs', 'Destination': '/home/agent/.ssh'}),
            lambda x: x['Config']['Env'].append('NO_PROXY=*'),
            lambda x: x['Config']['Env'].append('CLAUDE_CODE_OAUTH_TOKEN=synthetic'),
        ]
        for index, mutation in enumerate(mutations):
            with self.subTest(case=index):
                obj = copy.deepcopy(original)
                mutation(obj)
                with self.assertRaises(RuntimeError): self.ctl.check_container(obj, 'example/alpha')

    def test_inspection_failure_not_absence(self):
        self.ctl.docker = lambda *a, **kw: response(code=1, error=b'permission denied')
        with self.assertRaises(RuntimeError): self.ctl.inspect('volume', 'anything')


class CredentialTests(Fixture):
    def grant(self):
        return {'token': 'synthetic-token', 'repositories': [{'id': 101}],
                'permissions': {'contents': 'read', 'metadata': 'read'},
                'expires_at': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=59)).isoformat()}

    def attempt(self, mutation=None):
        grant = self.grant()
        if mutation: mutation(grant)
        calls = []
        def mock(path, token, method='GET', body=None):
            calls.append((path, method, body))
            if path.endswith('/installation'):
                return {'id': 9, 'app_id': 42, 'account': {'login': 'example'}}
            if path.endswith('/access_tokens'): return grant
            if path.startswith('/repos/'): return {'id': 101, 'full_name': 'example/alpha', 'private': True}
        with patch.object(r, 'checked_api', side_effect=mock), patch.object(subprocess, 'run', return_value=response()) as sign:
            sign.return_value.stdout = b'synthetic-signature'
            if mutation:
                with self.assertRaises((RuntimeError, ValueError)): self.ctl.mint('example/alpha')
                self.assertEqual(calls[-1][:2], ('/installation/token', 'DELETE'))
            else:
                result = self.ctl.mint('example/alpha')
                self.assertEqual(result['repository_id'], 101)
                self.assertEqual(calls[1][2], {'repository_ids': [101], 'permissions': {'contents': 'read', 'metadata': 'read'}})

    def test_exact_token_request(self): self.attempt()
    def test_wrong_repo_revoked(self): self.attempt(lambda g: g.update(repositories=[{'id': 102}]))
    def test_multiple_repos_revoked(self): self.attempt(lambda g: g['repositories'].append({'id': 102}))
    def test_write_escalation_revoked(self): self.attempt(lambda g: g['permissions'].update(contents='write'))
    def test_unexpected_admin_revoked(self): self.attempt(lambda g: g['permissions'].update(administration='write'))
    def test_missing_permission_revoked(self): self.attempt(lambda g: g['permissions'].pop('contents'))
    def test_expired_revoked(self): self.attempt(lambda g: g.update(expires_at='2000-01-01T00:00:00Z'))
    def test_long_lifetime_revoked(self): self.attempt(lambda g: g.update(expires_at='2099-01-01T00:00:00Z'))

    def test_delivery_failure_revokes(self):
        self.start()
        with patch.object(self.ctl, 'mint', return_value=self.grant()), patch.object(self.ctl, 'check'), \
             patch.object(self.ctl, 'docker', side_effect=RuntimeError('synthetic failure')), patch.object(r, 'checked_api') as api:
            with self.assertRaises(RuntimeError): self.ctl.refresh('example/alpha')
            api.assert_called_once_with('/installation/token', 'synthetic-token', 'DELETE')

    def test_bidirectional_denial_and_cleanup(self):
        self.start()
        def mint(repo):
            g = self.grant()
            g['token'] = repo
            return g
        def checked(path, token, *args):
            if path == '/installation/repositories':
                return {'repositories': [{'id': self.ctl.c['repositories'][token]['id']}]}
        def api(path, token):
            return (200 if path == '/repos/' + token + '/branches' else 404), None
        with patch.object(self.ctl, 'mint', side_effect=mint), patch.object(r, 'checked_api', side_effect=checked) as check, patch.object(r, 'api', side_effect=api):
            result = self.ctl.verify('example/alpha', 'example/beta')
        self.assertEqual(len(result['credential_tests']), 2)
        self.assertEqual(sum(c.args[0] == '/installation/token' for c in check.call_args_list), 2)

    def test_rate_limit_not_accepted_as_denial(self):
        self.start()
        with patch.object(self.ctl, 'mint', return_value=self.grant()), patch.object(r, 'checked_api', return_value={'repositories': [{'id': 101}]}) as check, patch.object(r, 'api', side_effect=[(200, None), (403, None)]):
            with self.assertRaises(RuntimeError): self.ctl.verify('example/alpha', 'example/beta')
            self.assertEqual(check.call_args.args, ('/installation/token', 'synthetic-token', 'DELETE'))

    def test_public_sibling_refused(self):
        self.ctl.c['repositories']['example/beta']['private'] = False
        with self.assertRaises(RuntimeError): self.ctl.verify('example/alpha', 'example/beta')


if __name__ == '__main__':
    unittest.main()
