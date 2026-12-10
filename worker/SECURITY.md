# Security boundary and review notes

The adversary may control repository content, dependencies, issue/PR text and model instructions, and may execute code as the repository worker. The goal is to contain that worker's access to its assigned repository and approved services.

## Enforced by this implementation when correctly deployed

* Explicit private host state; no implicit host issuer/auth import.
* Explicit Docker context, bound daemon ID, bound image ID; Docker endpoint/context-store/API/platform environment overrides are removed.
* Namespaced ownership labels; reject mismatched volumes, networks and containers.
* Separate work/home volumes and internal/outbound networks per repository; no bind mounts or exposed ports in generated agent configurations.
* Non-root, read-only root, dropped capabilities, no-new-privileges; GitHub credential tmpfs.
* HTTPS CONNECT-authority allowlist, public resolved addresses only, verified-address connection. Actual network isolation requires live acceptance tests on the chosen runtime.
* GitHub App token request explicitly restricts repository ID and permissions; validate returned scope/expiry and actual repository identity; revoke rejected grants.
* Redirects disabled for authenticated API requests. Credential material is sent via stdin/file, never command-line token arguments or persistent Docker environment.
* Exact Git HTTPS path helper, and wrapper that removes inherited GitHub tokens before supplying the scoped token.

## Trusted and residual boundaries

Host administrator, Docker administrator, issuer signing keys, controller, image, runtime and common kernel are trusted. A compromised trusted setup AI or host can bypass these controls. Labels are collision/drift guards, not authorization against Docker administrators. Containers are not separate kernels. Agents in one repo share its home and can access that repo's provider credentials.

AI logins are account credentials, not repository-scoped credentials. Hosted apps may access all their selected repos. The proxy is not content DLP; allowed providers receive prompts/content and allowed endpoints may be abused for exfiltration. Public GitHub repositories remain readable. A worker can damage its own writable workspace; a write token can damage or merge within its own repo. Branch protection and owner approval remain separate.

The base image/client versions are pinned, but package-manager OS dependencies are not fully hermetic. No claim of binary provenance verification is made. The subnet pool must be reviewed for host/VPN conflicts as well as Docker allocations. The built-in allocator checks Docker networks only. A controller lock serializes this state directory; other controllers remain external races and Docker rejects overlapping IPAM allocations. Namespace collisions must be resolved by selecting a fresh namespace, not adopting foreign resources.

Runtime setup is deliberately a prerequisite: the tool cannot prove a Colima VM has no host mounts through Docker inspection alone. The operator must verify effective VM mounts and SSH forwarding before binding the daemon. macOS/Linux are the intended hosts; rootless/remote Docker and different architectures require deployment-specific acceptance.

## GitHub and cloud hardening beyond the local worker

Audit organization 2FA, default member access, app selected repositories, workflow token defaults, reusable-workflow access, shared secrets/runners, privileged pull-request triggers and unpinned actions. Do not run untrusted PR code with privileged secrets. Do not assume unavailable protection features are enforced or buy an upgrade automatically.

For cloud resources, separate repo federation, build, deployment and runtime identities. Inventory actual consumers of shared service accounts, registries, secrets and databases before migration. Build/provenance verification, runtime health and rollback are distinct gates. Establish a tested replacement and narrow rollback before any specifically authorized retirement; preserve unrelated auth hooks and workloads. None of this is automatically configured by this local preview.

## Failure and recovery

Plans are not proof; offline mocks are not enforcement. A 403 may be rate limiting and does not pass the credential-denial gate. No full matrix or live model acceptance is pre-certified here. Partial setup may leave owned resources; inspect and recover narrowly. No automatic destructive cleanup or credential-broadening fallback exists. Stop does not erase persistent provider logins or revoke tokens issued outside its trusted ledger. Never log credential files to diagnose a failure.

Archive manifest hashes prove consistency only, not authenticity. Keep the externally supplied archive checksum and provenance of the package. Public distribution remains held pending review and license choice.

## Proxy and runtime limits clarified by review

The proxy authorizes the CONNECT hostname and resolved public IP. The revised proxy requires the initial cleartext TLS ClientHello SNI to match CONNECT, rejects encrypted ClientHello, and binds its listener to the internal network alias. It does NOT authenticate server certificates, bind encrypted HTTP Host, or inspect payloads. Clients must still validate TLS certificates. Shared/CDN endpoints may serve other tenants and allowed services can carry arbitrary data. Do not treat it as strict application-destination enforcement or protection against exfiltration. The initial-SNI guard is new and needs a fresh live client test; unsupported handshakes fail closed. The allowlist includes client telemetry/experiment endpoints; review it with the owner. Removing any endpoint requires a new client acceptance test, not silent reuse of the earlier pass.

Container inspection checks selected isolation-critical settings against the expected configuration; it is not a complete Docker policy attestation. Docker administrators and daemon defaults remain trusted. The short root ownership setup has no network, drops all capabilities except CHOWN, and has a read-only root and a process limit. It touches only the two labeled volume roots, not repository contents recursively. It repeats to recover partially initialized volumes. Docker's standard seccomp and host AppArmor policy remain runtime prerequisites, not shipped/pinned policy artifacts. Never weaken them to fix a startup failure.

Provider-account identity and host-operator prompt injection are outside container enforcement. Treat worker output as adversarial. Host services on an internal bridge gateway remain reachable unless separately restricted. See Docker’s [internal network behavior](https://docs.docker.com/reference/cli/docker/network/create/) and Moby’s [internal DNS advisory](https://github.com/moby/moby/security/advisories/GHSA-mq39-4gv4-mvpx). The version floor is only one prerequisite; actual negative tests remain required.
