# Public preview acceptance — 0.3.0-preview.5

Full bounded live acceptance passed on macOS with two fresh Linux workers. Existing environments were preserved; no model API calls or spending occurred. Both workers and the new gateway were stopped, and all test tokens were revoked.

| Check | Result |
|---|---|
| Packaged runtime init/check/start and two enrollments | PASS |
| Actual gateway strict TLS, hostname mismatch rejection, unauthenticated management rejection | PASS |
| Authenticated own-repository checkout, one-repository read-only token | PASS |
| Sibling GitHub token access | Denied (404) |
| Sibling API/Git network routes and push | Denied (403) |
| Refresh preserves dirty files and HEAD | PASS |
| Refresh/stop revoke pending tokens | Confirmed unauthorized (401) |
| Existing-state, policy-drift and sandbox-identity drift refusal | PASS |
| Unprivileged worker and sibling/host filesystem separation | PASS |
| Offline tests | 103 passed |

The requested preview.4 also passed full live acceptance. Before publication, dependency review found known advisories in its bundled Dulwich/urllib3 versions. Preview.5 updates them to 1.2.22/2.8.0. A live TypeError exposed an HTTP-pool API change; the integration now uses explicit strict TLS direct/proxy factories. Its initial failure remains recorded; successful live checkouts and refreshes were run after repair. No TLS verification was disabled.

See LIVE-ACCEPTANCE-preview4.json, LIVE-ACCEPTANCE-preview5.json and DEPENDENCY-REVIEW.json. The latter is a point-in-time advisory query, not proof of no vulnerabilities. Private raw audit data, tokens, issuer keys, repository identities and host paths are excluded.

## Limits

This is a development preview, not certification of every attack boundary. Windows has no live acceptance. AI inference was not rerun in this acceptance and no provider charges were incurred. Existing organization owners, shared provider installations and cloud IAM are separate trust boundaries. The Python worker image has not received a complete vulnerability assessment here. Original project code remains UNLICENSED; bundled third-party license terms are retained.

Download the release ZIP and checksum, then extract into a fresh directory. Follow START-HERE.md and docs/QUICKSTART.md. The exact package verifier intentionally rejects extra files; verify an archive extraction before adding local controller state. GitHub source checkout includes .git metadata and is not the exact release archive.
