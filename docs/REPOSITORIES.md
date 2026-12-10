# Real repositories and operation-scoped token refresh

These commands run on the trusted controller, never inside the agent workspace. They support macOS/Linux controllers. On Windows use a separately trusted WSL2/Linux controller and isolated worker VM; native Windows refuses. The preceding preview.3 bootstrap and repository commands passed a bounded live macOS run with a strict CA compatibility finding. Preview.4 fixes that finding and passes strict local TLS tests; no new full OpenShell or Windows live run is claimed.

Prepare a fresh runtime first using [BOOTSTRAP.md](BOOTSTRAP.md). This revision requires its bootstrap manifest during enrollment; it does not adopt a manually configured older runtime.

## Prerequisites the implementing AI must verify

1. The user authorizes a **new pilot**, names the private repository and an independently verified, existing private sibling as a negative control. Current scope is read-only and branch `main`. No repository creation, App installation changes, write grants or organization changes are performed by these commands.
2. A dedicated private GitHub App is already installed on the explicitly approved repositories. Its PEM stays in an owned mode-0700 directory, mode-0600 file outside this package, runtime home and all agent mounts. Never paste it into chat. The controller requests only one repository ID, Contents read and Metadata read, even if the installation ceiling is broader.
3. OpenShell **0.1.11** has been installed and a separate local gateway named `openshell` configured with verified mTLS, no host mounts or auto-attached providers. The CLI executable must be trusted, not group/world writable, and its SHA256 pinned in the config. The operator must separately verify the backend/VM, image and gateway security; enrollment does not install or attest the backend.
4. A private `runtime_home` contains that gateway's `config/`, `state/`, `cache/`, `data/`, `docker-config/` and `tls/` directories. The tool supplies those explicit paths and does not inherit host HOME, GitHub credentials, proxy settings or Docker configuration. Use canonical paths without symlink ancestors (including the real `/private/...` path on macOS if using temporary directories).
5. The approved immutable Linux image contains Python 3.12 at `/usr/local/bin/python3.12` and `/usr/local/bin/python3`. Git checkout uses the bundled pure-Python Git client; a system git executable is not required. Confirm the image, provider route and kernel restrictions separately. Do not substitute an unreviewed image to bypass a failure.

## Configure and enroll

Copy `repository.example.json` into a private operator directory. Replace **every placeholder**: actual repository names and numeric ID, immutable image digest, trusted OpenShell binary path/hash, private runtime home, App ID and PEM path, and exact inference gateway address pins/route. The inference configuration remains a separate prerequisite: this command does not start a model gateway, choose credentials, change spending controls or make model calls. A hostname/IP/route mismatch must stop setup.

For example, using your own canonical private directory:

```sh
umask 077
mkdir -p "$HOME/.config/repository-pilot"
cp docs/repository.example.json "$HOME/.config/repository-pilot/enrollment.json"
# Edit the nonsecret config; store the PEM separately with mode 0600.
node bin/repo-isolation.cjs repository-enroll \
  --config "$HOME/.config/repository-pilot/enrollment.json" \
  --state "$HOME/.config/repository-pilot/repo-a-state"
```

Enrollment creates a **new** named sandbox and private controller state. It refuses an existing state directory, binds the returned sandbox UUID, and compares effective policy with the compiled exact-repository policy. It never adopts or changes an existing environment. If creation times out or is ambiguous, retain the creation-intent receipt and reconcile the named sandbox; **do not delete the state and retry**. This preview has no automatic recovery/adoption command for an uncertain create.

Use a different state directory, sandbox name and repository configuration for each repository. Never point two enrollments at one sandbox. Do not attach broad account credentials or provider integrations to enrolled workers.

## Checkout and refresh

```sh
node bin/repo-isolation.cjs repository-refresh \
  --state "$HOME/.config/repository-pilot/repo-a-state"
```

The first successful operation clones `main` into that worker's `/sandbox/workspace`. Later refreshes fetch objects and update `refs/remotes/origin/main`; they **do not change HEAD, index or working files**, merge, reset, push, execute repository hooks, or run a model. Review incoming changes separately. An existing non-Git directory, mismatched origin or symlink checkout is refused. A remote branch movement between metadata lookup and fetch is refused; existing working files are preserved.

Every operation:

- locks the host-owned controller state and revokes any pending lease from an interrupted operation;
- checks the bound sandbox UUID, readiness and exact effective policy before minting;
- obtains a fresh single-repository read-only token and verifies its repository listing;
- verifies the sibling is inaccessible at GitHub (404), and inside the sandbox verifies own metadata access, sibling API/Git denials and push-route denial (403);
- sends the credential through stdin over the authenticated management channel, never a command-line argument or remote URL;
- revokes the token in `finally`, verifies a subsequent 401, and only then writes `last-fetch.json`.

A 404 is meaningful only with the independently established existing/private sibling prerequisite. Worker reports are bounded observations from an untrusted process, not cryptographic attestations or proof against a compromised host/backend. No daemon refreshes credentials in the background. The token is usable during the bounded operation and is not a reusable login for arbitrary agent commands.

## Interrupted operation / stop

```sh
node bin/repo-isolation.cjs repository-stop \
  --state "$HOME/.config/repository-pilot/repo-a-state"
```

This revokes recorded leases from host state without starting the worker or minting another token. It does **not** stop the VM or inference gateway. Runtime binary drift does not prevent this revocation path. A failed revocation remains in the ledger and blocks subsequent issuance; preserve that ledger and resolve the provider access failure. Do not let an agent edit controller state or issue tokens itself.

The operator remains responsible for closing the separate model gateway, maintaining its STOP/spending controls, and eventually retiring an authorized pilot. Existing credentials, Apps and environments are not revoked or modified by enrollment.
