#!/usr/bin/env python3
"""Validate extracted package against its included manifest; not a signature check."""
import hashlib
import json
from pathlib import Path


def verify(root):
    root = Path(root)
    manifest = json.loads((root / 'MANIFEST.json').read_text())
    expected = manifest['files']
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() or p.is_symlink()}
    if actual != set(expected) | {'MANIFEST.json'}:
        raise ValueError('Unexpected package files: ' + ', '.join(sorted(actual - (set(expected) | {'MANIFEST.json'}))) + '; missing: ' + ', '.join(sorted((set(expected) | {'MANIFEST.json'}) - actual)))
    for name, record in expected.items():
        path = root / name
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError('Unsafe package path')
        data = path.read_bytes()
        if len(data) != record['size'] or hashlib.sha256(data).hexdigest() != record['sha256']:
            raise ValueError('Hash/size mismatch: ' + name)
    return len(expected)


if __name__ == '__main__':
    print(json.dumps({'verified_files': verify(Path(__file__).resolve().parent), 'authenticity': 'not established by self-contained hashes'}))
