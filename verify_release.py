"""Check exact release contents; the archive's external digest is the trust anchor."""
import hashlib,json,sys
from pathlib import Path
root=Path(__file__).resolve().parent
try:
    manifest=json.loads((root/'RELEASE-MANIFEST.json').read_text())
    files={str(p.relative_to(root)):p for p in root.rglob('*') if p.is_file()}
    if any(p.is_symlink() for p in root.rglob('*')):
        raise ValueError('symlink')
    if set(files)-{'RELEASE-MANIFEST.json'}!=set(manifest['files']):
        raise ValueError('file inventory')
    if any(hashlib.sha256(files[n].read_bytes()).hexdigest()!=h for n,h in manifest['files'].items()):
        raise ValueError('digest')
    print(json.dumps({'status':'PASS','files':len(manifest['files']),'publisher_authenticity':'external digest required'}))
except (OSError,ValueError,KeyError,TypeError):
    print('{"status":"FAIL","reason":"Release content mismatch"}')
    sys.exit(2)
