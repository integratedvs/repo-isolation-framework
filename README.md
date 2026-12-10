# Repository Isolation Framework — development preview

A model-independent, AI-operated framework under construction for local agent isolation and remote repository protection. **Not release-ready; do not use this preview as a claim of complete protection.** This is a public pre-release; it is not a production security certification. Start with [the AI handoff](START-HERE.md).

The AI implements an explicit plan. Enforcement and acceptance must be deterministic, independent of the model's opinion. Missing controls must report UNVERIFIED and block strict activation.

Read [the market comparison and gap register](docs/MARKET-GAP-ANALYSIS.md) for current implemented/tested/unverified boundaries and release requirements.

Implemented local source:

- `node bin/repo-isolation.cjs --help`: unified development CLI.
- `node bin/repo-isolation.cjs test`: offline new-framework tests (no subprocess/network effects inside tests).
- `audit`, `plan`, `apply`, `verify`: remote GitHub baseline policy engine. Explicit host-only administrator token file required. Plan/apply are distinct. No ambient gh-token fallback.
- `runtime-init`, `runtime-check`, `runtime-start`: explicit fresh-runtime setup with short-path checks, dedicated TLS and separate Ed25519 launch signing; no installation, migration or automatic startup. See [bootstrap](docs/BOOTSTRAP.md).
- `repository-enroll`, `repository-refresh`, `repository-stop`: new OpenShell enrollment and single-repository read-only Git checkout/fetch with host-ledger revocation. See [setup and refresh](docs/REPOSITORIES.md). Preview.4 and preview.5 have full bounded macOS live acceptance; see the release acceptance report.
- `worker -- ...`: preserved 0.2 worker controller; new wrapper refuses write tokens. Historical worker documentation and acceptance boundaries remain under `worker/`.
- `src/gateway.py`: experimental inference-only protocol adapter. Not wired into worker networking or exposed as a production daemon command. Live TLS/client/budget/concurrency acceptance still required.

No existing environment is changed by installation. No install lifecycle scripts or third-party npm dependencies. Do not install the controller into an agent-writable repository. Original code remains UNLICENSED; see LICENSE. The npm package stays private: download the reviewed GitHub release and verify its hash. No `npx` public install command is advertised.


Release line: **0.3.0-preview.5**. The requested preview.4 passed full macOS live acceptance, then dependency review found known advisories in its bundled libraries. The public preview updates those libraries and is separately tested. See docs/PUBLIC-RELEASE-ACCEPTANCE.md and docs/DEPENDENCY-REVIEW.json. This release does not claim Windows acceptance, full cloud/provider isolation, or an independently verified publisher identity.
