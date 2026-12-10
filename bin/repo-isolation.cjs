#!/usr/bin/env node
'use strict';
// No downloads, shell interpolation, dependencies or install-time hooks.
const { spawnSync } = require('node:child_process');
const path = require('node:path');
if (process.platform === 'win32') {
  console.error('Run inside the trusted WSL2/Linux controller. Native Windows is not supported; see docs/QUICKSTART.md.');
  process.exit(2);
}
const args = process.argv.slice(2);
const result = spawnSync('python3', ['-I', '-B', path.join(__dirname, '..', 'entry.py'), ...args], {
  stdio: 'inherit', shell: false,
});
if (result.error) {
  console.error('Python 3.10+ is required on the trusted controller; nothing was installed automatically.');
  process.exit(2);
}
process.exit(result.status === null ? 2 : result.status);
