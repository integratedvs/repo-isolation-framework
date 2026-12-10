import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import package_tool as package
import verify_package


class PackageTests(unittest.TestCase):
    def test_scan_blocks_secret_and_identity(self):
        for data in [b'-----BEGIN ' + b'PRIVATE KEY-----', b'ghp_' + b'a' * 30,
                     b'sk-' + b'a' * 40, b'sk-ant-' + b'b' * 40, b'xoxb-' + b'c' * 30,
                     b'AIza' + b'd' * 35, b'eyJ' + b'e' * 15 + b'.' + b'f' * 15 + b'.',
                     b'/' + b'Users/' + b'example-user/private', b'person' + b'@example.invalid']:
            with self.subTest(data=data[:8]), self.assertRaises(ValueError): package.scan('fixture', data)

    def test_allowlist_and_hash_tamper(self):
        payload = package.entries()
        self.assertEqual(set(payload), set(package.FILES) | {'MANIFEST.json'})
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, data in payload.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(data)
            self.assertEqual(verify_package.verify(root), len(package.FILES))
            (root / 'README.md').write_text('changed')
            with self.assertRaises(ValueError): verify_package.verify(root)

    def test_extra_file_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'MANIFEST.json').write_text(json.dumps({'files': {}}))
            (root / 'unexpected').write_text('not allowed')
            with self.assertRaises(ValueError): verify_package.verify(root)


if __name__ == '__main__':
    unittest.main()
