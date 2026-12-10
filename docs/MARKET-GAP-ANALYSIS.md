# Market comparison and implementation gaps

Research date: 2026-12-04. Primary documentation review, not independent live testing of competitors. Versioned documentation and deployment defaults matter. Vendor capability descriptions are not security certifications. Prices and licensing were not exhaustively evaluated. No purchases, installations, publications or live environment changes were made for this comparison.

## Conclusion

There is substantial overlap with existing products. Docker Sandboxes and NVIDIA OpenShell are the closest runtime/control-plane comparisons. Anthropic Sandbox Runtime is a close npm-distributed arbitrary-process sandbox. Agentgateway addresses model-independent inference and tool mediation. GitHub's native policy/security controls and StepSecurity address remote source and CI protection.

The opportunity is a cohesive, AI-operated repository-protection lifecycle: explicit policy -> capability discovery -> deterministic plan -> exact authorization -> enforcement -> positive and negative tests -> evidence -> continuous drift response. Do not market a new sandbox, credential proxy or model-independent gateway as unique. Prefer reviewed adapters to suitable existing implementations while retaining a stable policy and acceptance contract.

## Evidence-bound comparison

| Product | Documented relevant capabilities | What our current implementation lacks | Appropriate role |
|---|---|---|---|
| Docker Sandboxes | A microVM and separate kernel per sandbox; host-side credential substitution; local Mac, Windows and Linux installation; governance and MCP integration. | Our live-tested pilot uses separate containers/networks inside one dedicated VM, so sibling repositories share a guest kernel. We lack equivalent per-repository microVM verification, OS keychain integration and Windows live acceptance. | Candidate runtime adapter; verify exact version and defaults, disable shared skills and unnecessary host mounts/SSH/MCP access. |
| NVIDIA OpenShell | External supervisor, kernel/runtime policy enforcement, credential placeholders, model routing, REST/GraphQL/MCP inspection, policy-change prover. | No independently integrated external supervisor/backend interface, general request-level policy, binary-bound egress, formal policy widening analysis or fleet authorization. | Candidate enforcement backend; policy must be enforce rather than audit, scoped and version-pinned. |
| Anthropic Sandbox Runtime | npm distribution, arbitrary-process filesystem/network confinement, Mac/Linux implementations and Windows alpha. | Ours requires a dedicated Docker VM and lacks native Windows acceptance and lightweight arbitrary-process integration. | Optional process adapter only after acceptance; read defaults and weaker modes differ from our strict policy. |
| agentgateway | Multiple model protocols/providers, MCP/A2A mediation, authorization, rate limits, TLS and observability. | Our gateway is an experimental narrow protocol subset, not a production streaming server or broad client-compatibility implementation. No MCP policy implementation, durable multi-process quota service or OIDC/RBAC integration. | Prefer an adapter for established gateway features rather than recreating a general gateway. |
| GitHub native security | Server-side rulesets, required checks, secret push protection, code-scanning merge protection and bypass controls. | Our new remote module only adds a default-branch ruleset and safer Actions defaults. It does not install scanners, enforce sensitive-path ownership, configure secret push protection, cover all refs/environments or eliminate inherited authority. | Essential enforcement substrate, with explicit capability/entitlement discovery. |
| StepSecurity Harden-Runner | CI runtime network/file/process monitoring and egress controls; package security integration. | Workflow text triage is not CI runtime enforcement. No runner network policy, ephemeral runner acceptance, package quarantine/cooldown or process-linked CI telemetry. | CI backend candidate. Documented private/self-hosted coverage requires an enterprise tier; never assume free availability or purchase automatically. |
| E2B | Managed sandbox lifecycle and per-sandbox egress allow/deny; cloud deployment options. | No hosted scaling/service lifecycle, regional placement, managed cleanup or independent cloud backend tests. | Optional hosted backend after explicit data-location/cost approval; outbound internet defaults to allowed and must be tightened. |

Primary sources:

- Docker isolation: https://docs.docker.com/ai/sandboxes/security/isolation
- Docker credentials: https://docs.docker.com/ai/sandboxes/configuration/credentials/
- Docker install/platforms: https://docs.docker.com/ai/sandboxes/install/
- Docker trust boundaries: https://docs.docker.com/ai/sandboxes/security/
- Docker release/security fix: https://docs.docker.com/ai/sandboxes/release-notes/
- OpenShell architecture (latest observed v0.1.11): https://docs.nvidia.com/openshell/latest/about/architecture
- OpenShell policy schema: https://docs.nvidia.com/openshell/latest/how-it-works/policies/schema
- Anthropic Sandbox Runtime: https://github.com/anthropics/sandbox-runtime
- Agentgateway: https://agentgateway.dev/docs/standalone/latest/
- GitHub push protection: https://docs.github.com/en/code-security/concepts/secret-security/push-protection
- GitHub code scanning merge protection: https://docs.github.com/en/code-security/concepts/code-scanning/merge-protection
- Harden-Runner source/docs: https://github.com/step-security/harden-runner
- E2B network defaults: https://docs.e2b.dev/network/internet-access
- npm trusted publishing: https://docs.npmjs.com/trusted-publishers/

## Lessons that materially change the design

### 1. Credential destination binding is a security invariant

Docker release notes document a fix for CVE-2026-136998: a modified third-party kit could reuse an approved service binding to send a stored credential to a different host. Our session must bind the actual provider origin, protocol, authentication mode, model allowlist and budget, not only an alias. The experimental gateway now hashes that provider configuration at issuance and rejects a changed binding. A regression test proves the request is not forwarded. This is an offline property, not live gateway certification.

### 2. An allowlisted domain is not an authorized operation

An agent able to reach a legitimate service may still call a dangerous path or upload data. OpenShell's inspected protocols distinguish methods, paths and operations. Our tested 0.2 proxy checks CONNECT authority/SNI and destination, not GitHub API operations or content. GitHub token scope remains the effective remote permission boundary. A strict future gateway must bind repository/resource/method and reject equivalent encoded paths, redirects, cross-origin credential forwarding and unknown endpoints.

### 3. A container pair is not a separate kernel

Our existing dedicated VM protects the host, but sibling workers share its kernel. A per-repository microVM or equivalently reviewed backend provides a stronger sibling boundary. Do not transfer the existing container/network denial results to a new runtime or describe them as kernel-escape proof.

### 4. Local and remote execution have different credentials

A safe local agent can still submit code that, once accepted, runs in privileged CI. Default read-only GITHUB_TOKEN permissions do not override explicit job permissions, reusable workflow credentials, repository secrets, self-hosted runners or OIDC trust. Strict write admission must wait for tested CI and resource identity isolation; a human audit acknowledgement alone is not a deterministic proof.

### 5. npm distribution is an additional trust boundary

No install scripts and no application dependencies reduce exposure, but do not authenticate the publisher. Publication readiness requires a controlled package namespace, immutable releases, independently anchored signatures/provenance, protected release workflow, dependency/base-image inventory, revocation/advisory process and exact installed-byte verification. Keep the preview private and unpublished until these gates pass. A package installed under an agent-writable project can be replaced by that agent; install the trusted controller outside its workspace.

## Prioritized missing work and deterministic acceptance criteria

| Priority | Gap | Required observable outcome |
|---|---|---|
| P0 | Unified admission state machine | No runnable strict profile if any mandatory control is FAIL or UNVERIFIED. Same policy + observed state + verifier version yields same decision. AI commentary cannot change it. |
| P0 | Provider authority outside worker | No provider key/OAuth token in worker or volumes; only expiring per-repository gateway authority; provider/account APIs, other sessions and destination rebinding denied. |
| P0 | Remote branch/ref/workflow governance | Protected target refs reject direct/force push, deletion and unreviewed sensitive changes; required checks bind trusted App IDs; no agent bypass; production settings changes verified server-side. |
| P0 | CI privilege isolation | Trusted/untrusted workflow paths separated; no shared cross-repository secrets/runners; OIDC subject/audience/repo/ref/environment bound; malicious job negative controls fail. |
| P0 | Safe write/proposal channel | Agent cannot self-merge or publish; permitted change proposal can be reviewed without giving an untrusted branch access to production secrets. Positive proposal test and denied sensitive mutation tests. |
| P0 | Cloud/resource identity plugins | Per-repository principals and resource scopes verified with own-resource success and sibling-resource denial. Replacements work before shared access retirement. |
| P0 | Verified backend/platform matrix | macOS and Windows fresh-host acceptance; kernel/network/filesystem/stop/reboot tests for each exact backend version. Unsupported combinations refuse activation. |
| P1 | Policy compiler/adapter contract | Each backend advertises controls it can enforce. Unsupported policy is an error, never silently dropped. Differential fixtures verify equivalent decisions across backends. |
| P1 | Continuous drift and revocation | Changed rules/grants/runtime/provider bindings invalidate admission; revoke new authority and contain only owned sessions; in-flight request limits explicit. |
| P1 | Trusted evidence | Content-minimized receipts bound to repo IDs, policy, source, runtime, credential issuer and verifier; protected/signable append-only records; missing evidence stays UNVERIFIED. |
| P1 | Supply-chain controls | Signed/provenance-bound npm or source release, SBOM, version pins, vulnerability policy and rollback/advisory process; no arbitrary lifecycle scripts under administrator authority. |
| P1 | Data-disclosure controls | Deterministic endpoint/resource restrictions and secret patterns, plus explicit permitted inference disclosure. Do not promise perfect semantic DLP or prompt-injection immunity. |
| P2 | Organization operations | SSO/RBAC, separation of setup/approval/execution, managed policy distribution, fleet inventory and scheduled reconciliation. |

## Current implementation status (do not confuse source with enforcement)

- Historical portable 0.2 worker: retained macOS live acceptance; unchanged source copied under worker/. It is not full remote/provider/cloud protection.
- New remote engine: source implemented; 29 offline cases cover planning, scope/actor/drift checks, uncertain writes, preservation and effective-rule verification. No live settings changes made by this new module.
- New generic gateway: experimental source; 14 offline cases cover three protocol subsets, endpoint/model/storage/tool constraints, session revocation and provider rebinding. Not connected to the existing workers; no paid/provider live request or end-to-end client test.
- New npm entry point: local preview only, private/unlicensed; no published package and no claim of secure distribution acceptance.
- Required strict admission, full CI/cloud adapters, strong multi-process gateway lifecycle and Windows acceptance remain implementation/release gates.

## Recommended product shape

One user-facing framework does not require one homegrown enforcement engine. Retain one CLI, one policy schema, one state machine and one evidence format; implement sandbox, GitHub, CI, inference and cloud integrations as version-pinned adapters. Start with one supported strict profile, then expand only after the same conformance suite passes. Never select or install a new backend automatically during a user's setup, buy a plan, weaken policy to fit a backend, or migrate an existing environment without authorization.
