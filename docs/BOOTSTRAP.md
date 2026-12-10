# Fresh runtime bootstrap

Use this only for a user-authorized **new** pilot. These commands neither install/upgrade dependencies nor purchase services. They do not adopt existing environments or select another account.

## Inputs the AI must resolve with the user

- Trusted macOS/Linux controller, Node 22+, Python 3.10+.
- Reviewed OpenShell **0.1.11** executable directory containing `openshell`, `openshell-gateway`, `openshell-driver-vm`, `openshell-prover`.
- The reviewed VM-support tools directory with `bin/` and `sbin/` (including the required filesystem utilities for the host). Backend installation/capability validation remains a prerequisite; missing dependencies must stop setup, not trigger upgrades.
- A canonical path to a reviewed **Ed25519-capable OpenSSL**. Do not assume macOS `/usr/bin/openssl` supports the required algorithm. Resolve symlinks explicitly and verify the chosen tool. No shell PATH fallback is used.
- Approved immutable Linux image with Python 3.12 at `/usr/local/bin/python3.12` and `/usr/local/bin/python3`.
- A new private canonical runtime-home path, **at most 60 UTF-8 bytes**, under an operator-owned directory; no symlink ancestors. The short path reserves space for VM Unix sockets on macOS. Never shorten it by replacing or moving an existing environment.
- An unused unprivileged loopback port, e.g. 19453. The starter never kills a process to claim a port.

Record dependency provenance separately. The bootstrap records hashes of the supplied OpenShell and cryptographic tools; a hash does not establish that a downloaded executable is trustworthy. Native Windows refuses. WSL/Linux is the documented Windows route and requires separate live acceptance on that host.

## Prepare without starting anything

From the verified extracted package, substitute approved absolute paths and image digest:

```sh
node bin/repo-isolation.cjs runtime-init \
  --home /ABSOLUTE/SHORT/NEW-PILOT \
  --bin-dir /ABSOLUTE/TRUSTED/OPENSHELL-BIN \
  --tools-dir /ABSOLUTE/TRUSTED/VM-TOOLS \
  --openssl /ABSOLUTE/CANONICAL/OPENSSL \
  --image REGISTRY/REVIEWED-IMAGE@sha256:EXACT_DIGEST \
  --port 19453

node bin/repo-isolation.cjs runtime-check \
  --home /ABSOLUTE/SHORT/NEW-PILOT
```

Initialization makes a new mode-0700 directory, mode-0600 files, dedicated local CA/server/client certificates, a separate **Ed25519 sandbox-launch signing key pair**, and a launch-key ID. It writes a loopback-only gateway configuration with host bind mounts and driver overrides disabled, a private mTLS CLI profile, and a bootstrap manifest. It never reuses another environment's private keys. OpenShell tool hashes and prepared-file hashes are bound in the manifest.

A successful check reports **PREPARED**, `runtime_started: false`, and `live_readiness: UNVERIFIED`. It checks path length, private ownership/permissions, required TLS and launch-signing files, recorded hashes, fixed gateway config, certificate validity, and strict OpenSSL chain/role/hostname verification. CA and leaf profiles are explicit: CA-only signing usage and path-length zero; non-CA leaves with separate serverAuth/clientAuth roles, key identifiers, and server hostname SANs. It does not prove the backend can launch a VM, authenticate to GitHub, or enforce networking. Repository enrollment runs this preflight before creating state or contacting the gateway.

Certificates last **seven days** for this bounded pilot. Missing, changed or expiring certificates stop the check; there is no silent renewal or key rotation. On a failed initialization, retain its `BOOTSTRAP-INTENT.json` and inspect the partial **new** directory. Choose a newly approved empty directory for a corrected attempt; never auto-overwrite or delete evidence. The tool does not install missing crypto algorithms.

## Start explicitly

In a dedicated terminal, after the user authorizes starting this fresh pilot:

```sh
node bin/repo-isolation.cjs runtime-start \
  --home /ABSOLUTE/SHORT/NEW-PILOT
```

This rechecks the manifest then starts the dedicated gateway in the foreground, bound to `127.0.0.1`, with mTLS management authentication enabled. As observed in preview.3, the listener may accept a TLS connection without a client certificate, while protected management RPCs reject unauthenticated requests. The certificate-profile fix does not change that authentication layer. It does not start an inference gateway or use model/API credentials. Keep this terminal open during enrollment/refresh. If startup fails, inspect its nonsecret diagnostics; do not select another account, weaken TLS or retry an uncertain repository creation.

Use a second terminal for the steps in [REPOSITORIES.md](REPOSITORIES.md). Set `runtime_home` to this exact directory and `openshell`/hash to the reviewed CLI recorded in `bootstrap.json`. Keep GitHub App PEM files outside both this runtime and the package.

## Stop deliberately

1. Run `repository-stop --state ...` for every enrolled repository to revoke pending GitHub token leases. Keep each ledger until revocation is confirmed.
2. Stop only the new sandbox names through the same explicit runtime profile. `repository-stop` is credential cleanup, not VM shutdown. Have the implementing AI use the OpenShell CLI with the isolated environment shown by `repositories.env`, never ambient gateway selection.
3. Ctrl-C the foreground `runtime-start` terminal. Verify its loopback listener is gone. Stopping the gateway does not itself prove all workers stopped; verify worker state separately.

Do not delete or stop any pre-existing environment. Do not include generated runtime directories, PEM files, token ledgers or raw logs in a shareable handoff.


## Strict TLS compatibility (preview.4)

The explicit certificate profiles fix BOOTSTRAP-CA-STRICT-001 from preview.3. `runtime-check` now runs `openssl verify -x509_strict` for the server and client roles and checks the localhost server name. It refuses the earlier incompatible CA rather than weakening verification or silently rotating an existing environment's keys. Existing preview.3 runtimes are not upgraded automatically; prepare a separately authorized fresh runtime for the new version.

To reproduce the local acceptance without GitHub, provider calls or VM startup:

```sh
python3 -I -B tests/strict_tls_acceptance.py \
  --openssl /ABSOLUTE/CANONICAL/OPENSSL \
  --bin-dir /ABSOLUTE/TRUSTED/OPENSHELL-BIN \
  --tools-dir /ABSOLUTE/TRUSTED/VM-TOOLS \
  --image REGISTRY/REVIEWED-IMAGE@sha256:EXACT_DIGEST \
  --report /PRIVATE/NEW-TLS-REPORT.json
```

This explicitly starts disposable **loopback-only** TLS test servers, generates temporary keys in a fresh short path under the operator's home, and removes them afterward. It uses Python's strict verification and OpenSSL `-x509_strict`, including mutual TLS and negative controls for hostname, trust and certificate roles. It is separate from the network-blocked unit suite. Python 3.14.4 and OpenSSL 3.6.3 were tested; this is not proof of every TLS implementation. The test server requires client certificates at handshake time; that setting is for certificate validation testing and does not assert that the OpenShell listener enforces authentication at the same layer.

Optional `--baseline-ca` and `--baseline-server` accept **public certificate files only** from preview.3 to reproduce the old failure. They are read, never modified; no private baseline keys are needed. Without these flags there are 11 checks; with the red/green baseline there are 12.
