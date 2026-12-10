#!/usr/bin/env python3
"""Build an unpublished, allowlisted, deterministic source archive; no networking."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parent
FILES = (
    'README.md', 'SECURITY.md', 'AI-SETUP-PROMPT.md', 'ACCEPTANCE.md', 'VALIDATION.md', 'MACOS.md', 'WINDOWS.md',
    'repo_agent.py', 'package_tool.py', 'verify_package.py',
    'runtime/Dockerfile', 'runtime/.dockerignore', 'runtime/egress_proxy.py', 'runtime/git-credential-isolated', 'runtime/agent-session',
    'tests/run_offline.py', 'tests/test_tool.py', 'tests/test_runtime_helpers.py', 'tests/test_package.py',
)


def scan(name, data, deny=()):
    text = data.decode('utf-8')
    patterns = [r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
                r'gh[pousr]_[A-Za-z0-9]{20,}', r'github_pat_[A-Za-z0-9_]{30,}',
                r'AKIA[A-Z0-9]{16}', r'sk-(?:ant-)?[A-Za-z0-9_-]{20,}',
                r'xox[abpr]-[A-Za-z0-9-]{20,}', r'AIza[A-Za-z0-9_-]{35}',
                r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.',
                r'https://hooks\.slack\.com/services/[A-Za-z0-9/]+', '/' + r'Users/[^/\s]+/',
                r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}']
    if any(re.search(p, text) for p in patterns) or any(s.lower() in text.lower() for s in deny):
        raise ValueError('Sanitization failed for ' + name + '; sensitive pattern or forbidden identifier')


def entries(root=ROOT, deny=()):
    result = {}
    for name in FILES:
        path = root / name
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError('Unsafe source path: ' + name)
        data = path.read_bytes()
        scan(name, data, deny)
        result[name] = data
    manifest = {name: {'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)} for name, data in result.items()}
    result['MANIFEST.json'] = (json.dumps({'format': 1, 'files': manifest}, sort_keys=True, indent=2) + '\n').encode()
    return result


def build(destination, deny=()):
    destination = Path(destination)
    if destination.exists():
        raise ValueError('Output exists; refusing overwrite')
    data = entries(deny=deny)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, value in sorted(data.items()):
            info = tarfile.TarInfo('portable-repo-agents/' + name)
            info.size = len(value)
            info.mode = 0o644
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            archive.addfile(info, io.BytesIO(value))
    with destination.open('xb') as f:
        with gzip.GzipFile(filename='', fileobj=f, mode='wb', mtime=0) as z:
            z.write(raw.getvalue())
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    print(json.dumps({'archive': str(destination), 'sha256': digest, 'files': len(data), 'published': False}))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', required=True)
    p.add_argument('--deny-string', action='append', default=[], help='Reject a deployment-specific identifier; repeatable')
    a = p.parse_args()
    build(a.output, a.deny_string)
