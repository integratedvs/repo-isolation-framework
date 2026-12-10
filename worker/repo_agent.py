#!/usr/bin/env python3
"""Explicit-state trusted-host controller. Python standard library only; macOS/Linux."""
import argparse
import base64
import contextlib
import datetime as dt
try:
    import fcntl
except ImportError:
    fcntl = None
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent
LABEL = 'portable-repo-agents'


def supported_host():
    require(sys.platform in ('darwin', 'linux') and fcntl is not None and hasattr(os, 'getuid'),
            'Native Windows is not supported. Follow WINDOWS.md: use a trusted Linux controller and a separate worker VM; do not run workers in the controller distro.')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def secure_file(path):
    path = Path(path)
    require(not path.is_symlink(), 'Credential/config symlinks are not accepted')
    s = path.stat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077,
            'Credential/config file must be owned by this user and private (0600)')
    return path


def secure_key(path):
    key = secure_file(path)
    parent = key.parent.stat()
    require(parent.st_uid == os.getuid() and not parent.st_mode & 0o077,
            'Signing key directory must be owned by this user and private (0700)')
    return key


def save(path, data):
    path = Path(path)
    require(not path.is_symlink(), 'Refusing symlink output')
    temp = path.with_name(path.name + '.new')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temp.exists():
            temp.unlink()


def repo_name(value):
    require(bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+', value)),
            'Expected OWNER/REPO, not a URL or path')
    require(value.split('/')[1] not in ('.', '..'), 'Invalid repository name')
    return value


def validate(c):
    require(c.get('schema') == 1, 'Unsupported configuration schema')
    for field in ('context', 'namespace'):
        require(bool(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{2,60}', c.get(field, ''))),
                'Invalid ' + field)
    require(c['context'] != 'default', 'Use a dedicated Docker context, not default')
    require(bool(re.fullmatch(r'[a-z0-9][a-z0-9._/-]*:[a-zA-Z0-9_.-]+', c.get('image', ''))),
            'Use an explicit local image tag')
    pool = ipaddress.ip_network(c['subnet_pool'])
    require(pool.version == 4 and 16 <= pool.prefixlen <= 28 and pool.is_private,
            'Subnet pool must be a private IPv4 /16 through /28')
    ids = []
    names = []
    for name, row in c['repositories'].items():
        repo_name(name)
        require(type(row['id']) is int and row['id'] > 0 and type(row['private']) is bool,
                'Numeric repository ID and private boolean required')
        ids.append(row['id'])
        names.append(name.lower())
    require(len(ids) == len(set(ids)) and len(names) == len(set(names)), 'Duplicate repository identity')
    for owner, row in c['issuers'].items():
        repo_name(owner + '/check')
        require(type(row['app_id']) is int and row['app_id'] > 0, 'Invalid app ID')
        require(Path(row['key_path']).is_absolute(), 'Signing key path must be absolute')
    return c


def initialize(state, context, namespace, image, pool):
    state = Path(state).expanduser().absolute()
    require(not state.exists(), 'State directory already exists; refusing overwrite')
    c = validate(dict(schema=1, context=context, namespace=namespace, image=image,
                      subnet_pool=pool, daemon_id=None, image_id=None, repositories={}, issuers={}))
    state.mkdir(parents=True, mode=0o700)
    save(state / 'config.json', c)
    save(state / 'issued-tokens.json', {})
    return c


def free_subnet(pool, networks):
    used = [ipaddress.ip_network(x['Subnet']) for n in networks
            for x in (n.get('IPAM', {}).get('Config') or []) if x.get('Subnet')]
    for candidate in ipaddress.ip_network(pool).subnets(new_prefix=28):
        if not any(candidate.overlaps(x) for x in used if x.version == 4):
            return str(candidate)
    raise RuntimeError('Subnet pool exhausted; no existing networks changed')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def api(path, token, method='GET', body=None):
    require(path.startswith('/') and not path.startswith('//'), 'Invalid GitHub API path')
    request = urllib.request.Request('https://api.github.com' + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                 'X-GitHub-Api-Version': '2022-11-28'}, method=method)
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=30) as r:
            return r.status, json.load(r) if r.status != 204 else None
    except urllib.error.HTTPError as e:
        return e.code, None
    except (http.client.HTTPException, OSError, ValueError):
        raise RuntimeError('GitHub request failed: transport; retain token ledger and retry stop') from None


def checked_api(*args, **kwargs):
    status, data = api(*args, **kwargs)
    require(200 <= status < 300, 'GitHub request failed: HTTP ' + str(status))
    return data


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


class Controller:
    def __init__(self, state):
        self.state = Path(state).expanduser().absolute()
        require(not self.state.is_symlink(), 'State directory must not be a symlink')
        s = self.state.stat()
        require(s.st_uid == os.getuid() and not s.st_mode & 0o077, 'State directory must be private (0700)')
        self.config_path = secure_file(self.state / 'config.json')
        self.c = validate(json.loads(self.config_path.read_text()))

    @contextlib.contextmanager
    def lock(self, timeout=None):
        fd = os.open(self.state / 'controller.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as f:
            deadline = None if timeout is None else time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | (fcntl.LOCK_NB if timeout is not None else 0))
                    break
                except BlockingIOError:
                    require(time.monotonic() < deadline, 'Controller lock busy; retry stop')
                    time.sleep(0.05)
            self.c = validate(json.loads(secure_file(self.config_path).read_text()))
            yield

    def persist(self):
        save(self.config_path, self.c)

    def docker(self, *args, input=None, check=True, timeout=30):
        env = os.environ.copy()
        for key in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'DOCKER_CONFIG', 'DOCKER_API_VERSION', 'DOCKER_DEFAULT_PLATFORM'):
            env.pop(key, None)
        p = subprocess.run(['docker', '--context', self.c['context'], *args], input=input,
                           capture_output=True, env=env, timeout=timeout)
        require(not check or p.returncode == 0, 'Docker operation failed: ' + ' '.join(args[:2]))
        return p

    def inspect(self, kind, name):
        p = self.docker(kind, 'inspect', name, check=False)
        if p.returncode:
            error = p.stderr.decode(errors='replace')
            missing = bool(re.search(r'no such (?:object|image|container|volume|network)\b', error, re.I))
            missing = missing or (kind == 'network' and
                bool(re.search(r'network ' + re.escape(name) + r' not found(?:\s|$)', error)))
            require(missing, 'Docker inspection failed; not assuming absence')
            return None
        return json.loads(p.stdout)[0]

    def runtime(self, version_gate=True):
        info = json.loads(self.docker('info', '--format', '{{json .}}').stdout)
        require(info.get('OSType') == 'linux' and bool(info.get('ID')), 'A Linux Docker daemon is required')
        require(self.c['daemon_id'] == info['ID'], 'Runtime identity not bound or changed; run doctor and review')
        if version_gate:
            version = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)(?:[+~].*)?', info.get('ServerVersion', ''))
            require(version is not None and int(version[1]) >= 26, 'Reviewed Docker Engine 26+ stable required; do not upgrade existing runtimes automatically')
        return info

    def doctor(self):
        info = json.loads(self.docker('info', '--format', '{{json .}}').stdout)
        return {'context': self.c['context'], 'daemon_id': info.get('ID'), 'os_type': info.get('OSType'), 'server_version': info.get('ServerVersion'),
                'name': info.get('Name'), 'kernel': info.get('KernelVersion'),
                'bound': info.get('ID') == self.c['daemon_id'],
                'warning': 'This does not prove VM host mounts are absent; inspect runtime configuration separately.'}

    def name(self, repo):
        repo_name(repo)
        require(repo in self.c['repositories'], 'Repository is not enrolled')
        return self.c['namespace'] + '-' + str(self.c['repositories'][repo]['id'])

    def labels(self, repo):
        return {LABEL + '.instance': self.c['namespace'], LABEL + '.repository': repo}

    def check_labels(self, obj, repo):
        labels = obj.get('Labels') or obj.get('Config', {}).get('Labels') or {}
        require(all(labels.get(k) == v for k, v in self.labels(repo).items()), 'Resource ownership label mismatch')

    def label_args(self, repo):
        return [x for k, v in self.labels(repo).items() for x in ('--label', k + '=' + v)]

    def image(self):
        require(bool(self.c['image_id']), 'Build and bind the reviewed image first')
        obj = self.inspect('image', self.c['image'])
        require(obj and obj['Id'] == self.c['image_id'], 'Image tag changed; refusing to run')
        return self.c['image_id']

    def networks(self):
        ids = self.docker('network', 'ls', '-q').stdout.decode().split()
        return json.loads(self.docker('network', 'inspect', *ids).stdout) if ids else []

    def check_subnet(self, obj):
        subnets = [ipaddress.ip_network(x['Subnet']) for x in (obj.get('IPAM', {}).get('Config') or []) if x.get('Subnet')]
        pool = ipaddress.ip_network(self.c['subnet_pool'])
        require(bool(subnets) and all(x.version == 4 and x.subnet_of(pool) for x in subnets), 'Network subnet outside reviewed firewall pool')

    def network(self, name, repo, internal):
        obj = self.inspect('network', name)
        if obj:
            self.check_labels(obj, repo)
            self.check_subnet(obj)
            require(obj.get('Internal') == internal and obj.get('Driver') == 'bridge', 'Network isolation drift')
            return
        subnet = free_subnet(self.c['subnet_pool'], self.networks())
        self.docker('network', 'create', '--driver', 'bridge', *(['--internal'] if internal else []),
                    '--subnet', subnet, *self.label_args(repo), name)

    def check_container(self, obj, repo, proxy=False):
        self.check_labels(obj, repo)
        name = self.name(repo)
        h = obj['HostConfig']
        c = obj['Config']
        require(obj['Image'] == self.c['image_id'], 'Container image drift')
        require(c['User'] == '1000:1000' and h['ReadonlyRootfs'] and not h.get('Privileged'), 'Container privilege drift')
        security = h.get('SecurityOpt') or []
        require(h.get('CapDrop') == ['ALL'] and not h.get('CapAdd') and
                len(security) == 1 and security[0] in ('no-new-privileges', 'no-new-privileges:true'),
                'Container capability drift')
        require(not h.get('PortBindings') and not h.get('Devices') and not h.get('DeviceRequests') and not h.get('Binds') and not h.get('GroupAdd') and
                h.get('PidMode', '') == '' and h.get('IpcMode', '') in ('', 'private') and
                h.get('UTSMode', '') == '' and h.get('UsernsMode', '') == '' and
                h.get('CgroupnsMode', '') in ('', 'private'), 'Shared namespace or host exposure detected')
        require(h.get('Runtime', '') in ('', 'runc') and
                all(not h.get(k) for k in ('Sysctls', 'VolumesFrom', 'ExtraHosts', 'Dns', 'DnsOptions', 'DnsSearch')),
                'Unexpected runtime or network overrides')
        require(h.get('NetworkMode', name + '-internal') == name + '-internal', 'Network mode drift')
        expected_nets = {name + '-internal'}
        if proxy:
            expected_nets.add(name + '-egress')
        require(set(obj['NetworkSettings']['Networks']) == expected_nets, 'Container network drift')
        volumes = {m.get('Name'): m['Destination'] for m in obj['Mounts'] if m['Type'] == 'volume'}
        require(all(m['Type'] in ('volume', 'tmpfs') for m in obj['Mounts']), 'Unexpected mount type')
        require(len(volumes) == sum(m['Type'] == 'volume' for m in obj['Mounts']), 'Duplicate volume mounts')
        allowed_tmp = set() if proxy else {'/tmp', '/run/credentials'}
        require(all(m['Destination'] in allowed_tmp for m in obj['Mounts'] if m['Type'] == 'tmpfs'),
                'Unexpected temporary mount')
        require(volumes == ({} if proxy else {name + '-work': '/workspace', name + '-home': '/home/agent'}),
                'Workspace/home volume drift')
        tmp = h.get('Tmpfs') or {}
        require(set(tmp) == (set() if proxy else {'/tmp', '/run/credentials'}), 'Temporary mount drift')
        if not proxy:
            require(all(x in tmp['/tmp'] for x in ('nosuid', 'nodev')), 'Temporary directory flags drift')
            require(all(x in tmp['/run/credentials'] for x in ('noexec', 'nosuid', 'nodev', 'mode=0700')),
                    'Credential tmpfs flags drift')
        require(c.get('Cmd') == (['python3', '/opt/egress_proxy.py'] if proxy else ['sleep', 'infinity']) and
                not c.get('Entrypoint'), 'Container command drift')
        image = self.inspect('image', self.c['image'])
        expected_env = dict(x.split('=', 1) for x in image.get('Config', {}).get('Env', []))
        if not proxy:
            expected_env.update({k: 'http://egress:3128' for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy')})
            expected_env['NODE_USE_ENV_PROXY'] = '1'
        raw_env = c.get('Env') or []
        env = dict(x.split('=', 1) for x in raw_env if '=' in x)
        require(len(env) == len(raw_env) and env == expected_env, 'Container environment drift')
        require(not any(re.search(r'TOKEN|SECRET|PASSWORD|API_KEY', k, re.I) for k in env),
                'Persistent credential environment detected')

    def check(self, repo):
        self.runtime()
        self.image()
        n = self.name(repo)
        for suffix, internal in (('-internal', True), ('-egress', False)):
            obj = self.inspect('network', n + suffix)
            require(obj is not None, 'Missing network')
            self.check_labels(obj, repo)
            self.check_subnet(obj)
            allowed = {n, n + '-proxy'} if internal else {n + '-proxy'}
            require(all(x.get('Name') in allowed for x in (obj.get('Containers') or {}).values()), 'Foreign network member')
            require(obj['Internal'] == internal and obj.get('Driver') == 'bridge', 'Network isolation drift')
        for suffix in ('-work', '-home'):
            volume = self.inspect('volume', n + suffix)
            require(volume is not None, 'Missing volume')
            self.check_labels(volume, repo)
            require(volume['Driver'] == 'local' and not volume.get('Options'), 'Volume driver/options drift')
        for proxy in (True, False):
            obj = self.inspect('container', n + ('-proxy' if proxy else ''))
            require(obj is not None, 'Environment is not started')
            self.check_container(obj, repo, proxy)
            require(obj['State']['Running'], 'Container is not running')
        return {'repository': repo, 'container': n, 'configuration_verified': True}

    def start(self, repo):
        self.runtime()
        image = self.image()
        n = self.name(repo)
        # Refuse drift before volume setup or starting any existing process.
        for proxy in (True, False):
            obj = self.inspect('container', n + ('-proxy' if proxy else ''))
            if obj:
                self.check_container(obj, repo, proxy)
        for suffix in ('-work', '-home'):
            obj = self.inspect('volume', n + suffix)
            if obj:
                self.check_labels(obj, repo)
                require(obj['Driver'] == 'local' and not obj.get('Options'), 'Unsupported volume driver/options')
            else:
                self.docker('volume', 'create', *self.label_args(repo), n + suffix)
        self.network(n + '-internal', repo, True)
        self.network(n + '-egress', repo, False)
        mounts = ['--mount', 'type=volume,src=' + n + '-work,dst=/workspace',
                  '--mount', 'type=volume,src=' + n + '-home,dst=/home/agent']
        self.docker('run', '--rm', '--network', 'none', '--user', '0', '--cap-drop', 'ALL', '--cap-add', 'CHOWN',
                    '--security-opt', 'no-new-privileges', '--read-only', '--pids-limit', '16', *mounts, image, 'chown', '1000:1000', '/workspace', '/home/agent')
        common = ['--read-only', '--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                  *self.label_args(repo)]
        if not self.inspect('container', n + '-proxy'):
            self.docker('create', '--name', n + '-proxy', '--network', n + '-internal', '--network-alias', 'egress',
                        *common, '--pids-limit', '64', '--memory', '128m', image, 'python3', '/opt/egress_proxy.py')
            self.docker('network', 'connect', n + '-egress', n + '-proxy')
        self.docker('start', n + '-proxy')
        if not self.inspect('container', n):
            env = [x for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy')
                   for x in ('-e', k + '=http://egress:3128')]
            self.docker('create', '--name', n, '--network', n + '-internal', *common, '--pids-limit', '256',
                        '--memory', '2g', '--cpus', '1.5', '--tmpfs', '/tmp:rw,nosuid,nodev,size=512m',
                        '--tmpfs', '/run/credentials:rw,noexec,nosuid,nodev,size=1m,uid=1000,gid=1000,mode=0700',
                        *mounts, *env, '-e', 'NODE_USE_ENV_PROXY=1', image)
        self.docker('start', n)
        return self.check(repo)

    def mint(self, repo, write=False):
        self.ledger()
        self.name(repo)
        owner = repo.split('/')[0]
        require(owner in self.c['issuers'], 'No issuer configured for owner')
        issuer = self.c['issuers'][owner]
        key = secure_key(issuer['key_path'])
        require(not key.resolve().is_relative_to(ROOT), 'Signing keys must stay outside package directory')
        now = int(time.time())
        unsigned = b64(b'{"alg":"RS256","typ":"JWT"}') + '.' + b64(json.dumps(
            {'iat': now - 60, 'exp': now + 540, 'iss': str(issuer['app_id'])}).encode())
        signature = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', str(key)], input=unsigned.encode(),
                                   capture_output=True, timeout=30)
        require(signature.returncode == 0, 'Signing failed')
        jwt = unsigned + '.' + b64(signature.stdout)
        installation = checked_api('/repos/' + repo + '/installation', jwt)
        require(installation['account']['login'].lower() == owner.lower() and
                installation['app_id'] == issuer['app_id'], 'Installation identity mismatch')
        perms = {'contents': 'write' if write else 'read', 'metadata': 'read'}
        if write:
            perms['pull_requests'] = 'write'
        rid = self.c['repositories'][repo]['id']
        grant = checked_api('/app/installations/' + str(installation['id']) + '/access_tokens', jwt, 'POST',
                            {'repository_ids': [rid], 'permissions': perms})
        try:
            require(isinstance(grant.get('token'), str) and bool(grant['token']), 'Missing issued token')
            self.remember(repo, {'token': grant['token'], 'expires_at': grant.get('expires_at', 'unknown')})
            require([r['id'] for r in grant.get('repositories', [])] == [rid], 'Token repository scope mismatch')
            require(grant.get('permissions') == perms, 'Token permissions mismatch')
            expires = dt.datetime.fromisoformat(grant['expires_at'].replace('Z', '+00:00'))
            require(now < expires.timestamp() <= now + 3660, 'Token expiry outside one-hour bound')
            actual = checked_api('/repos/' + repo, grant['token'])
            require(actual['id'] == rid and actual['full_name'].lower() == repo.lower() and
                    actual['private'] == self.c['repositories'][repo]['private'], 'Remote repository identity mismatch')
            return dict(repository=repo, repository_id=rid, token=grant['token'],
                        permissions=perms, expires_at=grant['expires_at'])
        except Exception:
            if grant.get('token'):
                checked_api('/installation/token', grant['token'], 'DELETE')
            raise

    def ledger(self):
        path = self.state / 'issued-tokens.json'
        require(path.exists(), 'Missing trusted token ledger; do not adopt a legacy environment or infer no live tokens')
        data = json.loads(secure_file(path).read_text())
        require(isinstance(data, dict), 'Invalid token ledger')
        return data

    def remember(self, repo, grant):
        ledger = self.ledger()
        ledger.setdefault(repo, []).append({'token': grant['token'], 'expires_at': grant['expires_at']})
        save(self.state / 'issued-tokens.json', ledger)

    def revoke_recorded(self, repo):
        ledger = self.ledger()
        # Never read token state from the untrusted worker. Retain records on any
        # ambiguous provider result so a later stop can retry the same credentials.
        records = ledger.get(repo, [])
        for grant in records:
            status, _ = api('/installation/token', grant['token'], 'DELETE')
            require(status in (204, 401), 'Recorded token revocation not confirmed; leaving containers in place')
        ledger[repo] = []
        save(self.state / 'issued-tokens.json', ledger)
        return len(records)

    def contain(self, repo):
        failures = []
        try:
            self.runtime(version_gate=False)
        except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, OSError, TypeError):
            return False, ['runtime_unverified']
        n = self.name(repo)
        for name in (n, n + '-proxy'):
            try:
                obj = self.inspect('container', name)
                if obj is not None:
                    self.check_labels(obj, repo)
                    self.docker('rm', '-f', name, timeout=15)
            except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, OSError, TypeError):
                failures.append('worker_unconfirmed' if name == n else 'proxy_unconfirmed')
        return not failures, failures

    def stop(self, repo):
        # Do not wait behind worker-influenced operations before containment.
        confirmed, failures = self.contain(repo)
        result = {'repository': repo, 'containment_confirmed': confirmed,
                  'containment_errors': failures, 'volumes_retained': True,
                  'revocation_pending': True,
                  'limits': 'Only recorded tokens; external tokens and provider logins are unaffected'}
        try:
            acquired = False
            with self.lock(timeout=3):
                acquired = True
                # Reconcile concurrent setup after acquiring the serialization lock.
                confirmed, failures = self.contain(repo)
                result.update(containment_confirmed=confirmed, containment_errors=failures)
                result['recorded_tokens_invalidated'] = self.revoke_recorded(repo)
                result['revocation_pending'] = False
        except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError, OSError, TypeError):
            if not acquired:
                result['containment_observed_before_lock'] = confirmed
                result['containment_confirmed'] = False
            result['warning'] = 'Recovery incomplete; retain private ledger and retry stop. Recorded tokens may remain valid until expiry. Do not assume containment when unconfirmed.'
        return result

    def refresh(self, repo, write=False):
        self.check(repo)
        self.revoke_recorded(repo)  # An explicit refresh replaces, rather than accumulates, permissions.
        grant = self.mint(repo, write)
        code = "import os,sys,json,stat;d=json.load(sys.stdin);p='/run/credentials/github.json';fd=os.open(p,os.O_CREAT|os.O_WRONLY|os.O_TRUNC|os.O_NOFOLLOW|os.O_NONBLOCK,0o600);assert stat.S_ISREG(os.fstat(fd).st_mode);os.fchmod(fd,0o600);f=os.fdopen(fd,'w');json.dump(d,f);f.close()"
        try:
            self.docker('exec', '-i', self.name(repo), 'python3', '-I', '-c', code, input=json.dumps(grant).encode(), timeout=15)
            self.docker('exec', self.name(repo), 'git', 'config', '--global', 'credential.helper', 'isolated', timeout=15)
            self.docker('exec', self.name(repo), 'git', 'config', '--global', 'credential.useHttpPath', 'true', timeout=15)
        except Exception:
            checked_api('/installation/token', grant['token'], 'DELETE')
            raise
        return {k: v for k, v in grant.items() if k != 'token'}

    def verify(self, repo, sibling):
        require(repo != sibling and self.c['repositories'].get(sibling, {}).get('private') is True,
                'Choose a different enrolled private sibling for denial tests')
        self.check(repo)
        results = []
        for source, target in ((repo, sibling), (sibling, repo)):
            require(self.c['repositories'][target]['private'], 'Denial target must be private')
            grant = self.mint(source)
            try:
                token = grant['token']
                listed = checked_api('/installation/repositories', token)
                require([r['id'] for r in listed['repositories']] == [self.c['repositories'][source]['id']],
                        'Token listing scope mismatch')
                own, _ = api('/repos/' + source + '/branches', token)
                denied, _ = api('/repos/' + target + '/branches', token)
                results.append(dict(source=source, target=target, own_status=own, sibling_status=denied))
                require(own == 200 and denied == 404, 'Denial test failed or inconclusive; require own200/sibling404')
            finally:
                checked_api('/installation/token', grant['token'], 'DELETE')
        return {'credential_tests': results, 'temporary_tokens_revoked': True,
                'limits': 'API credential tests and container config only; run network/client acceptance separately.'}


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state', required=True, help='Explicit private state directory; never defaults to existing host credentials')
    p.add_argument('--apply', action='store_true', help='Execute the requested effect; otherwise print a plan')
    sub = p.add_subparsers(dest='action', required=True)
    q = sub.add_parser('init')
    q.add_argument('--context', required=True)
    q.add_argument('--namespace', required=True)
    q.add_argument('--image', default='portable-repo-agent:local')
    q.add_argument('--subnet-pool', default='10.231.0.0/16')
    sub.add_parser('doctor')
    q = sub.add_parser('bind-runtime')
    q.add_argument('--daemon-id', required=True)
    q.add_argument('--confirm-dedicated-runtime', action='store_true', required=True)
    sub.add_parser('build')
    q = sub.add_parser('enroll')
    q.add_argument('repository')
    q.add_argument('--repo-id', type=int, required=True)
    q.add_argument('--visibility', choices=['private', 'public'], required=True)
    q.add_argument('--app-id', type=int, required=True)
    q.add_argument('--key-path', required=True)
    for action in ('start', 'check', 'refresh', 'clone', 'run', 'stop', 'verify'):
        q = sub.add_parser(action)
        q.add_argument('repository')
        if action == 'refresh':
            q.add_argument('--write', action='store_true')
        if action == 'run':
            q.add_argument('command', nargs=argparse.REMAINDER)
        if action == 'verify':
            q.add_argument('--sibling', required=True)
    return p


def main(argv=None):
    a = parser().parse_args(argv)
    supported_host()
    if a.action not in ('doctor', 'check') and not a.apply:
        print(json.dumps({'plan_only': True, 'action': a.action, 'state': a.state,
                          'repository': getattr(a, 'repository', None),
                          'write': getattr(a, 'write', False), 'next': 'Review arguments, then add --apply before subcommand.'}))
        return
    if a.action == 'init':
        initialize(a.state, a.context, a.namespace, a.image, a.subnet_pool)
        print('Private state initialized; no runtime or GitHub changes')
        return
    ctl = Controller(a.state)
    if a.action == 'stop':
        result = ctl.stop(a.repository)
        print(json.dumps(result, indent=2))
        return 0 if result['containment_confirmed'] and not result['revocation_pending'] else 1
    if a.action == 'clone':
        with ctl.lock():
            ctl.check(a.repository)
            n = ctl.name(a.repository)
            exists = ctl.docker('exec', n, 'test', '-e', '/workspace/repo', check=False, timeout=15)
            require(exists.returncode == 1, 'Workspace exists or inspection failed; refusing clone')
            ctl.refresh(a.repository)
        # Long Git work must not block the controller's stop/revocation lock.
        ctl.docker('exec', n, 'git', 'clone', 'https://github.com/' + a.repository + '.git', '/workspace/repo', timeout=900)
        print(json.dumps({'cloned': a.repository}))
        return
    if a.action == 'run':
        # Validate under lock, but do not hold it for an interactive agent session:
        # the operator must still be able to refresh credentials or stop it.
        with ctl.lock():
            ctl.check(a.repository)
        command = a.command[1:] if a.command[:1] == ['--'] else a.command
        require(bool(command), 'Specify a client or shell command after --')
        env = os.environ.copy()
        for key in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'DOCKER_CONFIG', 'DOCKER_API_VERSION', 'DOCKER_DEFAULT_PLATFORM'):
            env.pop(key, None)
        return subprocess.call(['docker', '--context', ctl.c['context'], 'exec', '-i',
            *(['-t'] if sys.stdin.isatty() else []), '-w', '/workspace/repo', ctl.name(a.repository),
            'agent-session', *command], env=env)
    with ctl.lock():
        result = None
        if a.action == 'doctor':
            result = ctl.doctor()
        elif a.action == 'bind-runtime':
            observed = ctl.doctor()
            require(observed['os_type'] == 'linux' and observed['daemon_id'] == a.daemon_id, 'Runtime identity mismatch')
            require(ctl.c['daemon_id'] in (None, a.daemon_id), 'Runtime already bound to another daemon')
            ctl.c['daemon_id'] = a.daemon_id
            ctl.persist()
            result = {'bound': a.daemon_id}
        elif a.action == 'build':
            ctl.runtime()
            require(ctl.inspect('image', ctl.c['image']) is None, 'Image tag exists; use a fresh reviewed image tag')
            ctl.docker('build', '--tag', ctl.c['image'], str(ROOT / 'runtime'), timeout=1800)
            ctl.c['image_id'] = ctl.inspect('image', ctl.c['image'])['Id']
            ctl.persist()
            result = {'image_id': ctl.c['image_id']}
        elif a.action == 'enroll':
            repo_name(a.repository)
            owner = a.repository.split('/')[0]
            issuer = {'app_id': a.app_id, 'key_path': str(secure_key(Path(a.key_path).expanduser().absolute()))}
            row = {'id': a.repo_id, 'private': a.visibility == 'private'}
            require(ctl.c['repositories'].get(a.repository, row) == row, 'Repository already enrolled with different identity')
            require(ctl.c['issuers'].get(owner, issuer) == issuer, 'Owner issuer conflict; refusing replacement')
            ctl.c['repositories'][a.repository] = row
            ctl.c['issuers'][owner] = issuer
            validate(ctl.c)
            ctl.persist()
            result = {'enrolled': a.repository, 'remote_identity': 'Verified on first token issuance, not by local enrollment'}
        elif a.action == 'start':
            result = ctl.start(a.repository)
        elif a.action == 'check':
            result = ctl.check(a.repository)
        elif a.action == 'refresh':
            result = ctl.refresh(a.repository, a.write)
        elif a.action == 'verify':
            result = ctl.verify(a.repository, a.sibling)
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    try:
        sys.exit(main() or 0)
    except (RuntimeError, ValueError, KeyError, OSError, TypeError, subprocess.TimeoutExpired) as e:
        # Never dump API bodies, command inputs, signing data or credential files.
        print('Stopped: ' + str(e) if isinstance(e, RuntimeError) else 'Stopped: invalid input or unavailable dependency; inspect configuration privately.', file=sys.stderr)
        sys.exit(1)
