"""Executed inside the worker. One input-only credential; no shell or git hooks."""
import base64
import hashlib
from functools import partial
import json
import pathlib
import ssl
import sys
import tempfile
import urllib.error
import urllib.request


def run(p, workspace=None):
    # Dependencies arrive in memory from the trusted controller, never from the repo.
    data = base64.b64decode(p['client'], validate=True)
    if hashlib.sha256(data).hexdigest() != p['client_sha256']:
        raise ValueError('client digest')
    with tempfile.TemporaryDirectory(prefix='repo-client-') as d:
        lib = pathlib.Path(d) / 'client.zip'
        lib.write_bytes(data)
        sys.path.insert(0, str(lib))
        from dulwich.client import Urllib3HttpGitClient, default_urllib3_manager
        import urllib3
        from dulwich.config import ConfigDict
        from dulwich.repo import Repo
        repo, token = p['repository'], p['token']
        def status(url, method="GET", data=None):
            req = urllib.request.Request(url, data=data, method=method, headers={'Authorization': 'Bearer '+token})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        if status('https://api.github.com/repos/'+repo) != 200:
            raise ValueError('own repository unavailable')
        if status('https://api.github.com/repos/'+p['sibling']) != 403:
            raise ValueError('sibling network not denied')
        if status('https://github.com/'+p['sibling']+'.git/info/refs?service=git-upload-pack') != 403:
            raise ValueError('sibling Git route not denied')
        if status('https://github.com/'+repo+'.git/git-receive-pack', 'POST', b'0000') != 403:
            raise ValueError('push route not denied')
        pool = default_urllib3_manager(ConfigDict(), base_url='https://github.com',
                                      pool_manager_cls=partial(urllib3.PoolManager, ssl_context=ssl.create_default_context(), retries=0),
                                      proxy_manager_cls=partial(urllib3.ProxyManager, ssl_context=ssl.create_default_context(), retries=0),
                                      cert_reqs='CERT_REQUIRED', timeout=30)
        client = Urllib3HttpGitClient('https://github.com', pool_manager=pool,
                                     username='x-access-token', password=token)
        target = pathlib.Path(workspace or '/sandbox/workspace')
        origin = ('https://github.com/'+repo+'.git').encode()
        if target.exists() or target.is_symlink():
            if target.is_symlink() or (target/'.git').is_symlink() or not (target/'.git').is_dir():
                raise ValueError('not an owned checkout')
            with Repo(str(target)) as r:
                if r.get_config().get((b'remote', b'origin'), b'url') != origin:
                    raise ValueError('origin mismatch')
                fetched = client.fetch('/'+repo+'.git', r, progress=lambda _: None)
                head = fetched.refs.get(b'refs/heads/main')
                if head != p['expected_head'].encode():
                    raise ValueError('remote moved; review and retry')
                r.refs[b'refs/remotes/origin/main'] = head
                result = {'action': 'fetched', 'working_tree_updated': False}
        else:
            with client.clone('/'+repo+'.git', str(target), branch='main', checkout=True,
                              progress=lambda _: None) as r:
                head = r.head()
                if head != p['expected_head'].encode():
                    raise ValueError('remote moved; checkout is unaccepted')
                result = {'action': 'cloned', 'working_tree_updated': True}
        if token.encode() in (target/'.git/config').read_bytes():
            raise ValueError('credential in git config')
        return {**result, 'head': head.decode(), 'sibling_network_status': 403, 'sibling_git_status': 403, 'push_route_status': 403,
                'workspace': str(target), 'credential_in_git_config': False}


if __name__ == '__main__':
    try:
        print(json.dumps(run(json.load(sys.stdin))))
    except Exception:
        # Never surface dependency errors containing headers, URLs or credentials.
        print('{"status":"refused","reason":"Worker checkout/fetch failed"}')
        sys.exit(2)
