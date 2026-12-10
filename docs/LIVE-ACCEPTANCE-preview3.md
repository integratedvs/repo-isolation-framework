# Live acceptance — 0.3.0-preview.3

Date: 2026-12-09. **Requested command workflow: PASS. Overall disposition: PASS WITH FINDINGS.** The exact frozen archive SHA256 is `61c846a0f776364a66f11c1ef133768fdd8f5f4d2de25144c113a6baed205d5f`. No package files were patched.

## Live results

The packaged runtime-init, runtime-check and runtime-start commands successfully prepared and launched a fresh, separate macOS pilot. Dedicated TLS and Ed25519 launch material were created; public identities differed from the previous pilot. No manual bootstrap repair was needed. Both approved existing private test repositories enrolled with separate sandbox identities and successfully checked out their own main revisions.

Each token listed one repository with Contents read/Metadata read. GitHub denied sibling access with 404 in both directions. Sandbox sibling API/Git and push routes returned 403. Refresh fetched without changing dirty README files or HEAD. Deliberately pending tokens were revoked by refresh, with subsequent 401; explicit repository-stop changed a live pending token from 200 to 401. Both host ledgers ended empty. Existing-state, effective-policy drift and sandbox-identity drift were refused. Workers ran as UID 1000 and saw neither host home nor sibling marker files.

The protected management RPC rejected a request without client credentials (gRPC status 16). A TLS connection without a client certificate was accepted, and an unknown root route returned 404. Thus the observed guarantee is authenticated management operations, not mandatory client-certificate rejection during the TLS handshake. Server chain/hostname verification succeeded with OpenSSL and was not disabled.

## Open compatibility finding: BOOTSTRAP-CA-STRICT-001

An additional Python 3.14 default strict TLS client rejected the generated CA with **CA cert does not include key usage extension**. This does not negate the observed OpenShell/pinned-worker command passes, but prevents claiming general strict-client TLS interoperability. The recommended next change is a separately versioned candidate that explicitly generates CA Key Usage/Basic Constraints and appropriate leaf constraints, followed by strict-client checks. Do not disable strict verification or silently alter the tested artifact. This finding remains OPEN.

## Preservation and cleanup

Both new workers were stopped and the new gateway listener was absent after shutdown. All test tokens were revoked. Existing runtime inventories and selected prior-pilot files matched before/after, including prior TLS/launch/configuration records and the inference budget ledger. The earlier ledger remains five attempts / 1000 reserved cents; no additional model API calls or spending occurred. No App selections, repository grants, remote content, existing environments or frozen archives were changed. Nothing was published.

This is bounded macOS acceptance of bootstrap and read-only repository commands. No new inference-client, Windows, universal remote-policy/cloud/provider isolation or public-release acceptance is claimed. The companion JSON is sanitized; raw local audit evidence remains outside the shareable report.
