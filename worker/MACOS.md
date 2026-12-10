# macOS preparation and common-path handoff

The historical0.1.1 pilot ran on Apple Silicon macOS with Colima Linux Docker. New source revisions still require their own acceptance. Intel Mac dependency/image compatibility must be checked; an image index containing amd64 does not prove client/runtime behavior.

## 1. Read-only discovery

```sh
uname -m
sw_vers
command -v python3 docker colima openssl
python3 --version
docker context ls
colima list
df -h "$HOME"
```

Missing commands are prerequisites, not an instruction to reuse another Docker environment. Python3.10+ is required. Check available memory/storage before allocating a VM. Keep the user informed of installation/reboot/resource effects.

## 2. Install only missing approved prerequisites

If the user already uses Homebrew, inspect installed formulae and install only missing approved tools. A typical command for a fresh approved setup is `brew install python colima docker`; inspect the package manager's proposed changes and do not perform an unrelated upgrade. OpenSSL CLI is also required; use the available supported binary or an explicitly approved installation.

If Homebrew is absent, follow its official installation instructions at https://brew.sh/ after user authorization, or use another approved vendor-supported installation route. Do not run a copied install script from an untrusted repository. Package-manager software installation is not part of this tool's plan-only guarantee.

## 3. Create an unused dedicated profile

Choose a new profile name, context name, namespace, state directory and image tag. Confirm they do not collide with existing resources. Do not stop/reset another profile to free resources without approval.

```sh
colima start --help
colima start --profile isolated-pilot --runtime docker --mount none \
  --ssh-agent=false --ssh-config=false --activate=false --template=false \
  --cpu 2 --memory 4 --disk 40
```

Check local help first; flag names can differ by installed version. `--template=false` avoids inheriting a user's template mounts/settings. `--activate=false` preserves the active Docker context. Keep the user's SSH config unchanged. Resource sizes are a pilot starting point, not a reason to overcommit the host.

## 4. Verify the effective VM boundary

Read the new profile configuration and effective runtime configuration. Confirm empty host mounts and SSH-agent forwarding disabled. Check actual guest mounts as well:

```sh
colima ssh --profile isolated-pilot -- findmnt -t virtiofs,9p,fuse.sshfs --json
colima ssh --profile isolated-pilot -- cat /proc/mounts
docker context ls
docker --context colima-isolated-pilot info
```

An empty `filesystems` array is a successful no-match result; do not interpret the JSON wrapper as a mount. If the command is unavailable or fails for another reason, investigate rather than asserting no shares. The VM's own block devices and provisioning ISO are not host home-directory mounts. Any actual host folder share must be reconciled before binding the runtime.

## 5. Continue the common guide

Read README.md from its local-state initialization section onward. Run the controller on the Mac host, not inside the worker VM. Keep issuer keys in a separate protected host directory and use only your own verified repository IDs. Do not reuse another deployment's state/config/keys or infer app access from the sample names.

All repository work then runs through `repo_agent.py ... run OWNER/REPO -- ...`. Your original Mac checkout remains separate from the Docker workspace volume. AI sign-in happens inside each repository environment. A hosted/desktop session does not become isolated simply because it coordinates this setup.

Complete ACCEPTANCE.md on the selected fresh pilot. This guide does not authorize changing existing environments, copying credentials, broadening grants, buying upgrades or publishing.

References: https://github.com/abiosoft/colima and https://brew.sh/.
