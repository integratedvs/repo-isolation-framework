# Deployment acceptance record

Copy this file OUTSIDE the package into a new dated evidence directory. Fill observations; unchecked means not proven. Never record secret values. Retain command/config/source hashes and timestamps. No production destructive probes.

Deployment identifier: ___  Operator/user authorization: ___  Timestamp: ___

Package SHA256: ___  Controller SHA256: ___  Image ID: ___  Daemon ID/context: ___

Pilot OWNER/REPO + numeric ID: ___  Private sibling + numeric ID: ___

| Gate | Observed evidence and result |
|---|---|
| Offline tests pass on extracted package | |
| Dedicated runtime effective host mounts empty; SSH forwarding off | |
| No existing resources changed; fresh namespace and private state | |
| App installation owner/app ID and selected repos verified | |
| Signing key outside repo/package/VM, correct owner and private permissions | |
| Pilot container config check passes | |
| Token exact repo ID/read scope/expiry; own API200 | |
| Both directions private sibling API404 with own positives | |
| Own Git ls-remote succeeds from inside worker; sibling fails | |
| Git credential helper refuses sibling path without credential output | |
| No host directory, signing key, SSH/cloud auth/socket or sibling mounts | |
| Synthetic sibling workspace/home marker invisible to pilot | |
| Approved GitHub/provider TLS request succeeds | |
| Proxy denies host/metadata/unlisted domain | |
| Direct network path bypassing proxy denied | |
| Sibling test listener positive locally, unreachable from pilot | |
| Codex login + one bounded real model response, or explicitly not selected | |
| Claude login + one bounded real model response, or explicitly not selected | |
| Source tree clean after tests; active token still single repo | |
| Unrelated app permissions/selections/grants/workflows unchanged | |
| Test tokens revoked; listener and markers removed even on failure | |
| Stop preserves volumes and confirms current token invalidation | |

Use an authorized disposable listener, with an explicit cleanup trap/finally block. A closed port is not evidence of isolation. Use credential helper/stdin or an in-container test script that prints statuses only; never put tokens in URLs, shell traces or command arguments. Do not copy the agent's provider auth to another repo for testing.

After tests, record: enrolled/provisioned/cloned/authenticated/inference-tested/denial-tested/running as distinct states. Failures and unresolved checks: ___. Residual provider/host/cloud limits: ___. Owner acceptance: ___.

The included `verify` command covers configuration and bidirectional API-token checks only. Network, Git, login, model, stop and preservation gates above require additional live execution on the actual approved pilot. This preview is not accepted merely because offline tests pass.

## Additional 0.2 review gates (not yet live-executed)

* Stop a harmless pilot after its credential file becomes invalid JSON, a FIFO, absent, or a decoy; test PID exhaustion only within the pilot. Containment must complete without reading/execing worker data. Test stopped/drifted owned containers and refusal of foreign ownership labels. Provider outage must report revocation pending after containment, keep the trusted ledger, and permit a retry without a new token.
* Verify refresh invalidates the previous controller-recorded token, including write-to-read downgrade; old token401 and new own-repository200 are separate positive controls.
* Check host gateway/service ports, external DNS and any hypervisor-host gateway (including Colima host gateway where applicable) cannot reach sensitive host services. Record actual interfaces/ports/rules; ICMP denial is not proof that TCP is denied.
* With harmless TLS fixtures, demonstrate CONNECT to allowed host plus wrong SNI is rejected; allowed matching SNI and both real AI clients work. Unsupported/ECH handshakes must stop instead of bypassing the guard. Do not claim encrypted-content DLP.
* Run the whole matrix on the actual Windows controller/SSH/worker topology. Mac evidence and mock tests do not substitute for this.
