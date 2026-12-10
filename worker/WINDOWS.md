# Windows host path: trusted Linux controller + separate worker

**Documented path, not Windows-live-tested.** Do not run `repo_agent.py` in native Windows Python/PowerShell. It relies on Linux/macOS ownership, private modes and file locking. The early platform check stops native Windows before state changes.

The Windows arrangement has TWO distinct roles:

| Role | Location | Sensitive authority |
|---|---|---|
| Trusted controller | Dedicated WSL2 Ubuntu distro, or an approved Linux administration host | App signing key, state/config, Docker CLI and SSH client |
| Repository worker | Separate full Linux VM/host running Docker Engine | Per-repo containers, scoped tokens and isolated client logins only |

Do not run repository agents in the controller distro. Do not run the Docker worker daemon there. Do not store signing keys in the worker VM. WSL is a trusted administration surface here, not the hostile-code boundary. Existing WSL distributions and Docker Desktop environments must remain unchanged.

## A. Inspect Windows and choose an approved route

In PowerShell, read current capabilities:

```powershell
Get-ComputerInfo | Select-Object WindowsProductName, OsArchitecture
wsl --status
wsl --list --verbose
Get-Command Get-VM -ErrorAction SilentlyContinue
```

Choose unique controller-distro and worker-VM names before any effect. If WSL or virtualization needs enabling, get authorization for installation/reboot first; do not alter existing workloads automatically. Hyper-V is unavailable on Windows Home. Do not buy an upgrade or use an unofficial enablement workaround. Windows Home needs an already approved dedicated Linux worker elsewhere or a separately reviewed full-VM hypervisor; absent that, stop and state the blocker.

The path below targets an x86_64 Windows host and Ubuntu24.04 LTS. Windows ARM and alternate hypervisors are not covered by a live result here. Verify your architecture rather than selecting an arbitrary image.

## B. Prepare the trusted controller distro

If an unused official Ubuntu24.04 WSL distro is not already available, use the current official WSL installation instructions to install a fresh one, after authorization. `wsl --install -d Ubuntu-24.04` is an example only when that distro name is unused. It can require a restart. Never reset/unregister an existing distro or overwrite it. `wsl --list --online` lists available names.

In the new controller's Linux shell:

```sh
sudo apt-get update
sudo apt-get install -y python3 openssl ca-certificates curl gnupg openssh-client unzip
mkdir -m 700 "$HOME/portable-setup"
```

Install **Docker CLI only** in this controller using Docker's official Ubuntu repository: follow its repository/key setup, then install `docker-ce-cli` AND `docker-buildx-plugin` rather than the Engine/daemon packages. Verify `docker --version`. Do not enable Docker Desktop integration for this distro or import its contexts. Do not install a worker daemon in the controller.

Keep state and keys on the controller's Linux filesystem, not `/mnt/c` or another Windows-backed share: POSIX mode enforcement is required. The trusted operator may read the downloaded ZIP from Windows once, but only copy the sanitized bundle into this directory. No worker receives Windows drive mounts.

```sh
read -r -p 'Absolute Linux-visible path to the downloaded handoff ZIP: ' HANDOFF_ZIP
test -f "$HANDOFF_ZIP" && cp -- "$HANDOFF_ZIP" "$HOME/portable-setup/"
cd "$HOME/portable-setup"
```

Use the checksum supplied by the owner to verify the ZIP, extract into a new directory, verify the handoff manifest, and follow START-HERE.md. Do not execute the bundle before validating its identity. The path above is a placeholder, not a reason to scan another user's files. No private key belongs in the handoff folder. WSL export/backup includes the controller keys; protect it as credential material. The Windows host administrator and hypervisor remain trusted, just as the Mac host does.

If organizational policy disables WSL Windows-drive access, transfer the single sanitized ZIP through its approved mechanism; do not re-enable drive access as a workaround.

## C. Create the separate worker VM

On a Hyper-V-capable Windows host, use Hyper-V Manager's New Virtual Machine wizard with an unused name. Use a Generation2 VM, at least4GiB memory and40GiB disk for the initial pilot, and an approved NAT virtual switch. Do not change an existing switch or expose Docker ports. Use an official Ubuntu24.04 LTS ISO and verify its published checksum; confirm architecture. Use the documented Linux Secure Boot template if required rather than disabling Secure Boot silently.

Prefer a minimal Ubuntu Server ISO installation over a preconfigured desktop/Quick Create image with sharing services. Leave guest file-copy integrations disabled. Use the basic VM console. Do not enable shared folders/drives, clipboard redirection, enhanced-session host-resource sharing, or SSH-agent forwarding. Do not attach Windows disks or credential stores. Install Ubuntu with a dedicated trusted administrator account. Record the guest's IP from its console (`ip -brief address`). Use an approved stable address/reservation; if it changes, reconcile the alias and independently pinned host key rather than accepting a new key silently. All worker Docker operations will be controlled by this administrator, not by repository containers.

If using an approved dedicated Linux host instead, apply the same no-shares/no-agent-forwarding and administrator separation checks. The tool binds that worker's daemon ID, not the controller's local environment.

## D. Install and secure the worker daemon

In the **worker VM console**, install OpenSSH server and Docker Engine from official Ubuntu/Docker instructions. Follow Docker's current apt repository installation; do not pipe an unreviewed installer to a privileged shell. Typical package prerequisites include `openssh-server`, `ca-certificates` and `curl`; Docker's Engine packages include `docker-ce`, `docker-ce-cli`, `containerd.io`, and the official buildx plugin.

Authorize the dedicated administrator to use Docker according to Docker's post-installation guide. Docker-group membership is effectively root authority on that worker. It belongs only to the trusted setup operator. Repository agents remain non-root containers and receive no Docker socket.

Human/operator step: record `docker info --format '{{.ID}}'` in the worker console as the independent daemon identity, and compare it to controller `doctor`. Record the worker SSH host-key fingerprint directly in its console:

```sh
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Do not expose the Docker daemon over unauthenticated TCP. If a firewall is used, permit only the needed trusted administration SSH route; avoid blanket firewall disabling.

## E. Establish a verified administration connection

In the **controller distro**, generate a new SSH key for this worker only if the user approves and no correct key already exists:

```sh
ssh-keygen -t ed25519 -f "$HOME/.ssh/portable-worker" -C portable-worker-admin
```

Use a passphrase and unlock the dedicated key in a trusted controller-local SSH agent for the administration session; this is required for repeated noninteractive Docker commands. Do not use an unencrypted key to avoid prompts. Verify `ssh -o BatchMode=yes portable-worker true` succeeds after host-key enrollment, without forwarding the agent. Never forward that agent to the worker or a container. Install only the public key into the dedicated worker administrator's `authorized_keys`, using the verified VM console or an SSH connection whose fingerprint matches the console value. Do not copy the private key into the worker.

Create a dedicated alias in the controller's SSH config without overwriting existing entries:

```text
Host portable-worker
    HostName REPLACE_WITH_WORKER_IP
    User REPLACE_WITH_WORKER_ADMIN
    IdentityFile ~/.ssh/portable-worker
    IdentitiesOnly yes
    ForwardAgent no
    StrictHostKeyChecking yes
    HostKeyAlias portable-worker
```

Before connecting, inspect `ssh -G portable-worker`: confirm the intended hostname/user, identity file, `identitiesonly yes`, `forwardagent no` and strict host-key checking. Earlier SSH config entries can take precedence; stop on unexpected effective settings and reconcile the dedicated alias without altering unrelated hosts.

Enroll the matching host key in known_hosts only after comparing its fingerprint to the VM console. `ssh-keyscan` alone is not authentication. Do not use `StrictHostKeyChecking=no` to get past a failure.

```sh
ssh portable-worker docker info
docker context create portable-worker-context --docker host=ssh://portable-worker
docker --context portable-worker-context info
```

Check context names before creating; refuse a collision. Do not switch the global Docker context. These commands must reach the worker daemon. The controller's `doctor`/binding step pins its observed ID next.

## F. Continue the common setup

Use the README steps from local state initialization onward, substituting `portable-worker-context` for the Colima context. Run ALL `repo_agent.py` commands in the trusted controller distro. The source package stays there; Docker sends only the reviewed runtime build context to the remote daemon. The worker needs approved registry/package-network access for this build; that is distinct from container proxy policy. Do not disable a firewall wholesale. Record Docker Engine/CLI, SSH, WSL, Ubuntu and Windows versions in acceptance evidence.

Store the GitHub App signing key in a separate private controller directory, never the package or worker VM. It can be generated/downloaded through the user's approved browser and transferred directly into that protected controller location; remove only user-authorized temporary copies, never through automatic broad cleanup. State must be0700 and keys/config0600. No keys go in chat.

The `run` command executes Codex/Claude inside the remote worker container. For device/OAuth login, open the displayed URL in the Windows browser and enter a one-time code into the waiting client if prompted. Do not expect a remote localhost callback to reach the Windows browser. The documented Codex device flow and Claude code flow avoid a new port exposure. Do not forward callback ports or switch billing routes automatically.

## G. Complete Windows-specific acceptance

In addition to ACCEPTANCE.md, retain evidence that:

* Windows host, trusted controller distro and worker VM are distinct identities.
* Worker has no Windows drive/folder/credential shares or SSH-agent forwarding.
* Docker context uses the verified SSH alias; worker daemon ID is bound.
* No repository worker runs in WSL/controller; no issuer/SSH private keys exist in the worker/container.
* Package/controller state and keys have real POSIX private modes on the controller Linux filesystem.
* Own access and sibling denials, real client inference, proxy bypass denial, and stop/restart pass on THIS Windows-hosted deployment.

No Windows end-to-end pass has been executed in the Mac review environment. Documented commands and offline tests cannot replace that live gate. Stop on missing prerequisites rather than changing existing environments or purchasing upgrades.

Official references: [WSL installation](https://learn.microsoft.com/en-us/windows/wsl/install), [WSL configuration](https://learn.microsoft.com/en-us/windows/wsl/wsl-config), [Hyper-V availability](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/Install-Hyper-V), [Hyper-V VM creation](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/create-a-virtual-machine-in-hyper-v), [Docker Ubuntu installation](https://docs.docker.com/engine/install/ubuntu/), [Docker post-installation](https://docs.docker.com/engine/install/linux-postinstall/).

## Explicit preflight and human steps

The trusted setup AI’s shell runs INSIDE the controller distro. A Windows-only shell AI must use an approved `wsl -d <controller>` execution path or hand off these commands; it must not run native Python as a substitute. Hyper-V Manager, ISO installation, console identity checks and login/MFA are human steps unless the AI has an explicitly authorized UI tool. Replace prompts with an exact user-supplied sanitized-bundle path in noninteractive execution; never scan drives to guess it.

Before daemon binding or build, verify:

```sh
command -v docker
type -a docker
ls -l /var/run/docker.sock
docker context ls
docker buildx version
date -u
ssh -o BatchMode=yes portable-worker true
ssh portable-worker docker info
```

A missing local Docker socket in the controller is expected. Stop if a local/Desktop daemon or unexpected binary is selected. Compare UTC with the Windows clock and the worker before JWT issuance, especially after sleep; repair only the new controller/worker time service with authorization.

WSL2 NAT and Hyper-V virtual switches are NOT assumed mutually reachable. Test SSH reachability before creating issuers or starting a build. If the approved topology is not reachable, stop and present the exact networking blocker. Obtain a reviewed route through a dedicated switch/static address or an already reachable approved Linux worker. Do not enable host-wide forwarding, switch all WSL distros to mirrored networking, disable firewalls, or alter existing switches automatically. This networking choice cannot be pre-certified by a Mac-only document review.

On the fresh worker require key-only sshd and deny the chosen Docker pool access to host services, preserving the trusted controller SSH route. Verify effective sshd/firewall configuration and gateway-service denials. Have a human console available before applying approved network rules. Live acceptance must include this topology, interactive login path, Engine version and the new controller/proxy bytes.
