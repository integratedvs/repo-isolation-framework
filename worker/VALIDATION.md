# Preview validation scope

This release is an **offline-tested portable candidate**, not a live-deployment certification.

Tests use an in-memory stateful Docker fixture, synthetic signing material and mocked GitHub responses. The runner blocks real subprocess calls and network connections by default. Coverage includes:

* Plan-only behavior and private state creation; no overwrite or default-context fallback.
* Duplicate identity, key symlink and unsafe config rejection.
* Subnet overlap, null Docker IPAM config, IPv6 handling and exhaustion.
* Two repositories with distinct resources, idempotent reuse, foreign resource refusal.
* Daemon/image drift and container privilege/mount/network/credential-env drift.
* Exact token request, wrong/multiple repositories, permission escalation and expiry rejection/revocation.
* Failed token delivery cleanup; bidirectional denial positive controls; rate-limit refusal.
* Exact Git credential path/host/protocol/expiry; session wrapper removes inherited tokens.
* Proxy public-provider positive fixture; unlisted host/port/method/private-address denial without upstream connection.
* Allowlisted packaging, private-identifier/credential-pattern checks, hash tampering and unexpected-file detection.

CLI init/plan checks and archive extraction/hash validation are also performed on a temporary directory. No actual runtime build/start, GitHub token issuance, AI sign-in/model request, app selection or cloud change is required for these tests.

Not yet exercised for this portable candidate: real Docker image build, daemon/architecture compatibility, actual container networking, live GitHub installation/token calls, real client login/inference and end-to-end live recovery. Complete ACCEPTANCE.md on an authorized fresh pilot before claiming those properties. Prior deployment evidence for a different controller is not substituted.

The package is not published. No public distribution license has been selected. Sanitization is an allowlist plus pattern scan and human-readable source review, not a guarantee against every possible secret format.

## 0.2 review candidate

The bundled historical0.1.1 receipt is a separate immutable source identity. The0.2 controller has added strict runtime/environment checks, trusted host token tracking, Docker context-store override removal, and an early native-Windows refusal. Its Mac/Windows documentation is new. Current offline test results and reviewer dispositions are in the outer REVIEW-VALIDATION.json. No Windows-hosted end-to-end test is claimed. The Linux-over-SSH Docker route, Windows-browser logins and newly changed stop path need fresh live acceptance before adoption. Existing live environments were not migrated or changed during review.

The proxy now also has an initial TLS SNI guard and internal-listener binding. Its bytes differ from0.1.1; neither this change nor containment-first stop has a new live acceptance pass.
