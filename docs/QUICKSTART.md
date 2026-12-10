# Quick-start for another user's AI

This is a public development preview. Download the release ZIP, verify its published SHA256, and extract it into a fresh trusted directory before running check-package. The exact inventory verifier is intended for that extracted archive, not a checkout containing .git metadata. macOS bootstrap and repository isolation have live acceptance; Windows remains unverified. Read docs/PUBLIC-RELEASE-ACCEPTANCE.md for limits.

1. **Verify the handoff.** Obtain the archive and expected SHA256 through a trusted channel. Compare the archive hash before extracting. Keep the controller outside agent-writable repositories. From the extracted package run:
   ```sh
   node bin/repo-isolation.cjs check-package
   node bin/repo-isolation.cjs test
   ```
   These checks require no live credentials. Read [the sanitized acceptance report](SANITIZED-ACCEPTANCE.md).
2. **Agree on scope.** Record the existing private repository's name/numeric ID, an independently verified existing private sibling for denial testing, and authority to create a fresh pilot. Current Git operations are read-only on `main`. Do not migrate existing environments or expand App selections automatically.
3. **Prepare the host prerequisites.** Follow [BOOTSTRAP.md](BOOTSTRAP.md) to identify reviewed OpenShell 0.1.11, VM tools, an Ed25519-capable OpenSSL, an immutable Python image, a short new runtime path and a free port. Stop on missing dependencies; do not buy or upgrade anything. On Windows use a trusted WSL/Linux controller and separate worker VM; live Windows acceptance remains outstanding.
4. **Initialize and check locally.** Run `runtime-init` and `runtime-check` with those explicit inputs. The tool creates dedicated TLS and launch-signing keys only in the new private runtime. PREPARED is not live readiness. Review that no existing environment was adopted.
5. **Start the dedicated gateway.** Run `runtime-start` in a dedicated terminal under the user's pilot authorization. Keep model gateways stopped unless separately authorized and budgeted. Repository setup does not require paid inference.
6. **Supply the scoped GitHub issuer securely.** Use an existing approved private GitHub App installation restricted to the named repositories. Keep its PEM in a private host directory outside runtime/package/workspaces. Never paste keys into chat or copy broad human credentials into a worker. If the App is not installed/approved, show the exact required selection and permissions to the user; these commands do not grant them.
7. **Configure the repository.** Copy `docs/repository.example.json` to an operator-private file and replace every placeholder, including exact repository IDs, runtime home, CLI hash, image and inference endpoint pins. The inactive inference route must not be mistaken for a configured model service. Follow [REPOSITORIES.md](REPOSITORIES.md).
8. **Enroll and fetch.** Run:
   ```sh
   node bin/repo-isolation.cjs repository-enroll --config /PRIVATE/enrollment.json --state /PRIVATE/NEW-STATE
   node bin/repo-isolation.cjs repository-refresh --state /PRIVATE/NEW-STATE
   ```
   The first refresh clones into the worker's `/sandbox/workspace`. Later refreshes fetch `origin/main` without changing working files or HEAD. Each operation receives a new one-repository read-only token, verifies scope and denials, then revokes it. Use a separate configuration/state/sandbox for each repository. Report failures exactly; never replace them with an AI assessment of safety.
9. **Confirm and clean up.** Read `last-fetch.json`, verify token cleanup, and compare pre-existing-environment inventory. `repository-stop --state ...` revokes pending leases; it does not stop the VM or gateway. Follow BOOTSTRAP.md's separate worker/gateway shutdown steps. Do not delete evidence after ambiguous creation or failed revocation.
10. **Keep broader gates separate.** Existing remote rules, workflows, runner/cloud credentials, provider data retention and inference budgets need their own review. The `audit`, `plan`, `apply`, `verify` commands implement a separately authorized remote-policy path. See below; repository enrollment does not authorize it.

## Optional remote-policy path

Only under the user's explicit GitHub administration scope, copy `docs/policy.example.json` and supply a selected-repository host-only admin credential through a private file. Use `plan --policy POLICY --admin-token-file TOKEN_FILE --output NEW_PLAN`; review exact operations, workflow compatibility and audit gaps. `apply` requires the exact plan and audit hashes; it mutates GitHub and must not be run merely because this guide exists. `verify` re-reads baseline and effective rules. No automatic weakening, rollback, upgrades or uncertain-write retry is permitted. Empty CI requirements and unsupported entitlement remain gaps, not PASS.

The implementing AI may explain and execute approved steps. Deterministic checks decide the result. Read [START-HERE.md](../START-HERE.md) for a copyable instruction to give your AI and [the gap register](MARKET-GAP-ANALYSIS.md) for limits.
