"""Explicit-state OpenShell enrollment and operation-scoped read-only Git tokens."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import openshell_adapter as adapter
from remote import Refusal
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'worker'))
import repo_agent as ra
CLIENT_SHA = '32b6371701bccb89ebd8f7932debb976d61c1cec6e4ad8704107e8d8977d4e96'


def private(path, directory=False):
    p = Path(path).absolute()
    if any(x.is_symlink() for x in [p, *p.parents]):
        raise Refusal('Symlink configuration paths refused')
    s = p.stat()
    if s.st_uid != os.getuid() or s.st_mode & 0o077 or (not p.is_dir() if directory else not p.is_file()):
        raise Refusal('Use owned private directories (0700) and files (0600)')
    return p


def validate(c):
    if hashlib.sha256((ROOT/'worker/vendor/git-client.zip').read_bytes()).hexdigest() != CLIENT_SHA:
        raise Refusal('Bundled Git client digest mismatch')
    adapter.keys(c, {'schema','policy','sandbox','openshell','openshell_sha256','runtime_home','issuer'})
    if c['schema'] != 1 or not re.fullmatch(r'[a-z][a-z0-9-]{2,50}', c['sandbox']):
        raise Refusal('Invalid enrollment identity')
    adapter.validate(c['policy'])
    if '/usr/local/bin/python3.12' not in c['policy']['binaries']:
        raise Refusal('Reviewed image must contain Python 3.12 at /usr/local/bin/python3.12')
    adapter.keys(c['issuer'], {'app_id','key_path'})
    if type(c['issuer']['app_id']) is not int or c['issuer']['app_id'] <= 0:
        raise Refusal('Numeric GitHub App ID required')
    binary = Path(c['openshell'])
    if not binary.is_absolute() or not binary.is_file() or binary.is_symlink() or binary.stat().st_mode & 0o022:
        raise Refusal('Use an absolute trusted OpenShell executable')
    if hashlib.sha256(binary.read_bytes()).hexdigest() != c['openshell_sha256']:
        raise Refusal('OpenShell executable changed')
    home = private(c['runtime_home'], True)
    key = private(c['issuer']['key_path']); private(key.parent, True)
    if key.is_relative_to(ROOT) or key.is_relative_to(home):
        raise Refusal('Signing key must be outside package and runtime home')
    return c


def env(c):
    h = Path(c['runtime_home'])
    return {'PATH':'/usr/bin:/bin:/usr/sbin:/sbin', 'HOME':str(h),
            'XDG_CONFIG_HOME':str(h/'config'),'XDG_STATE_HOME':str(h/'state'),
            'XDG_CACHE_HOME':str(h/'cache'),'XDG_DATA_HOME':str(h/'data'),
            'DOCKER_CONFIG':str(h/'docker-config'),'OPENSHELL_LOCAL_TLS_DIR':str(h/'tls'),
            'OPENSHELL_TELEMETRY_DISABLED':'1','NO_COLOR':'1'}


def command(c, args, payload=None):
    p = subprocess.run([c['openshell'],'--gateway','openshell',*args], env=env(c),
                       input=payload, capture_output=True, text=True, timeout=180)
    if p.returncode:
        raise Refusal('OpenShell operation failed; no automatic retry; pending tokens must be revoked')
    return p.stdout


def normalized(policy):
    p = json.loads(json.dumps(policy))
    for item in p['network_policies'].values():
        item.pop('name', None)
    # OpenShell adds these fixed read-only runtime paths during creation.
    p['filesystem_policy']['read_only'] = sorted(set(p['filesystem_policy']['read_only'])-{'/var/log','/dev/urandom'})
    return p


def verify_runtime(c, binding):
    actual = json.loads(command(c, ['sandbox','get',c['sandbox'],'--output','json']))
    if actual.get('id') != binding['sandbox_id']:
        raise Refusal('Sandbox identity changed')
    if actual.get('phase', '').lower() != 'ready':
        raise Refusal('Sandbox is not ready')
    live = json.loads(command(c, ['policy','get',c['sandbox'],'--full','--output','json']))
    if normalized(live['policy']) != normalized(adapter.compile_policy(c['policy'])):
        raise Refusal('Effective sandbox policy drift; no credential issued')


def enroll(config, state):
    c = validate(json.loads(private(config).read_text()))
    state = Path(state).absolute(); private(state.parent, True)
    if state.exists() or state.is_symlink():
        raise Refusal('New state required; enrollment never adopts or overwrites environments')
    import bootstrap
    bootstrap.check(c['runtime_home'])
    ra.initialize(state, 'openshell-explicit', 'repo-pilot', 'metadata:only', '10.238.0.0/16')
    controller = ra.Controller(state)
    repo = c['policy']['repository']
    controller.c['issuers'] = {repo.split('/')[0]:c['issuer']}
    controller.c['repositories'] = {repo:{'id':c['policy']['repository_id'],'private':True}}
    controller.persist();ra.save(state/'enrollment.json',c)
    ra.save(state/'policy.json',adapter.compile_policy(c['policy']))
    # Creation intent is durable. Ambiguous failures leave state, never resubmit.
    ra.save(state/'binding.json',{'sandbox_id':None,'status':'creation-intent'})
    created = json.loads(command(c, ['sandbox','create','--name',c['sandbox'],'--from',c['policy']['image'],
        '--policy',str(state/'policy.json'),'--no-auto-providers','--no-create-retry',
        '--approval-mode','manual','--detach','--output','json','--','/usr/local/bin/python3',
        '-c','import time;time.sleep(86400)']))
    if not created.get('id'):
        raise Refusal('Creation identity unavailable; reconcile before proceeding')
    binding = {'sandbox_id':created['id'],'status':'created'}
    ra.save(state/'binding.json',binding)
    verify_runtime(c,binding)
    return {'status':'enrolled','repository':repo,'sandbox_id':created['id'],'credentials_issued':False}


def refresh(state, stop=False):
    private(state,True)
    c = json.loads(private(Path(state)/'enrollment.json').read_text())
    if not stop:
        validate(c)
    controller = ra.Controller(state);repo=c['policy']['repository']
    # Never inherit a host proxy for issuer operations. No shared gh credentials are read.
    for key in list(os.environ):
        if key.lower().endswith('_proxy'):
            os.environ.pop(key)
    with controller.lock(timeout=10):
        expected={repo:{'id':c['policy']['repository_id'],'private':True}}
        if controller.c['repositories']!=expected or controller.c['issuers']!={repo.split('/')[0]:c['issuer']}:
            raise Refusal('Controller scope drift')
        controller.revoke_recorded(repo)  # Reconcile prior interrupted lease before minting.
        if stop:
            return {'status':'revoked','credentials_issued':False}
        binding=json.loads(private(Path(state)/'binding.json').read_text())
        if not binding.get('sandbox_id'):
            raise Refusal('Creation unconfirmed; manual reconciliation required')
        verify_runtime(c,binding)
        grant=None
        try:
            grant=controller.mint(repo)
            listing=ra.checked_api('/installation/repositories',grant['token'])
            if [x['id'] for x in listing['repositories']] != [c['policy']['repository_id']]:
                raise Refusal('Token scope mismatch')
            sibling=c['policy']['sibling_repository']
            # Sibling existence/privacy must be independently established by the operator.
            # A 404 alone does not prove the target exists.
            code,_=ra.api('/repos/'+sibling,grant['token'])
            if code!=404:
                raise Refusal('Sibling access was not denied')
            head=ra.checked_api('/repos/'+repo+'/git/ref/heads/main',grant['token'])['object']['sha']
            payload={**grant,'sibling':sibling,'expected_head':head,'client_sha256':CLIENT_SHA,
                     'client':base64.b64encode((ROOT/'worker/vendor/git-client.zip').read_bytes()).decode()}
            output=command(c,['sandbox','exec',c['sandbox'],'--no-login-shell','--no-tty','--timeout','120',
                '--','/usr/local/bin/python3','-I','-c',(ROOT/'src/repository_worker.py').read_text()],json.dumps(payload))
            worker=json.loads(output)
            if worker.get('head')!=head or worker.get('action') not in ('cloned','fetched') or any(worker.get(k)!=403 for k in ('sibling_network_status','sibling_git_status','push_route_status')) or worker.get('credential_in_git_config') is not False:
                raise Refusal('Worker did not confirm bounded checkout/fetch')
            # Construct receipt from allowlisted fields; never echo worker-controlled diagnostics.
            result={'status':'passed','repository':repo,'head':head,'action':worker['action'],
                    'working_tree_updated':worker['action']=='cloned','github_sibling_status':404,
                    'worker_sibling_status':403,'worker_sibling_git_status':403,'push_route_status':403,'workspace':'/sandbox/workspace'}
        finally:
            controller.revoke_recorded(repo)
            if grant and ra.api('/installation/repositories',grant['token'])[0]!=401:
                raise Refusal('Revocation not confirmed; stop before further operations')
        result['token_revoked']=True
        ra.save(Path(state)/'last-fetch.json',result)
        return result
