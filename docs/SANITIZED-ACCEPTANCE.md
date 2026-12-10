# Current release evidence

See [public release acceptance](PUBLIC-RELEASE-ACCEPTANCE.md) for preview.5 and full preview.4 live results. The following is the historical preview.4 local-only report; its not-yet-rerun wording describes that earlier point in time.

# Sanitized acceptance — unpublished 0.3.0-preview.4

Date: 2026-12-09. No customer identifiers, private audit paths, PEM values, token ledgers or raw provider responses are included.

## Strict TLS finding disposition

**BOOTSTRAP-CA-STRICT-001 is fixed and verified for preview.4's new certificate generation.** The earlier preview.3 report remains unchanged historical evidence, including its OPEN finding. Existing certificates and environments were not changed or silently renewed.

New explicit CA extensions include critical Basic Constraints (`CA:true,pathlen:0`), critical signing Key Usage, and subject/authority key identifiers. Server/client leaves explicitly have `CA:false`, appropriate critical Key Usage, separate serverAuth/clientAuth EKUs and key identifiers. Server SANs retain the intended local hostnames/IP. SHA-256 signing and explicit request configuration avoid reliance on host OpenSSL defaults. `runtime-check` now refuses strict chain, role or hostname verification failures.

## Verification of the new code

- **103 network/subprocess-blocked unit and local Git integration tests passed.**
- **12 additional local TLS checks passed** using Python **3.14.4** and OpenSSL **3.6.3**, with strict verification enabled. The baseline public certificates reproduced the preview.3 missing-Key-Usage failure. Newly generated server and client chains passed strict verification. Python and OpenSSL completed authenticated TLS handshakes.
- Wrong hostnames, untrusted CAs, missing client certificates and swapped certificate roles were rejected. Verification was never disabled. The test servers bound only to loopback; no external API, model, or GitHub calls occurred. Temporary servers, keys and runtime were removed.
- The repository controller and worker source bytes match preview.3. The changed certificate bootstrap/preflight has not been followed by a new full OpenShell/repository live run. Strict local acceptance is not a claim that every TLS implementation, OS or backend has been tested.

Receipts: [strict TLS](STRICT-TLS-ACCEPTANCE.json), [unit/source binding](OFFLINE-ACCEPTANCE.json). Reproduction command: [BOOTSTRAP.md](BOOTSTRAP.md).

## Retained preview.3 live evidence

[The retained live report](LIVE-ACCEPTANCE-preview3.md) and [receipt](LIVE-ACCEPTANCE-preview3.json) record successful packaged bootstrap, two new repository enrollments, authenticated checkout, one-repository read-only tokens, sibling API/Git denials, push-route denial, refresh preserving dirty files/HEAD, confirmed revocation, drift refusal and cleanup. Existing environment inventory and selected files matched; no model spending or publication occurred. Its strict-client compatibility finding is closed for the newly generated preview.4 profile by the separate red/green checks above, not by rewriting that historical report.

The OpenShell management RPC refused unauthenticated access with gRPC 16, while the TLS listener accepted a connection without a client certificate. Authentication is enforced at the management API. The temporary strict-TLS test server's mandatory handshake client certificate setting does not change or redefine the OpenShell behavior.

## Limits and preservation

Existing environments and older archives remain unchanged. No new model/API test spending, grants, repository writes, merges, deployments or publication. Native Windows is unsupported; WSL/Linux remains documented without Windows live acceptance. Trusted host/backend/image/App and dependency provenance remain prerequisites. Remote workflows/cloud/provider isolation, inference gateways and budget enforcement remain separate gates. Seven-day pilot certificates are not automatically renewed. This remains a private development preview, not a complete strict-isolation or public-release acceptance.
