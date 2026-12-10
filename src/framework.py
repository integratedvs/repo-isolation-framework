#!/usr/bin/env python3
"""One trusted-host entry point for remote GitHub policy and isolated workers."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import remote
import openshell_adapter

ROOT = Path(__file__).resolve().parents[1]


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('guide', help='Print the end-to-end setup guide')
    sub.add_parser('check-package', help='Verify exact installed package bytes offline')
    sub.add_parser('test', help='Run new framework tests with network blocked')
    prepare = sub.add_parser('prepare', help='Compile a deterministic strict OpenShell profile; no live effects')
    prepare.add_argument('--policy', required=True)
    prepare.add_argument('--output', required=True)
    worker = sub.add_parser('worker', help='Run the preserved isolated-worker controller')
    worker.add_argument('args', nargs=argparse.REMAINDER)
    init = sub.add_parser('runtime-init', help='Prepare a NEW private runtime, TLS and launch signing offline')
    init.add_argument('--home', required=True)
    init.add_argument('--bin-dir', required=True)
    init.add_argument('--tools-dir', required=True)
    init.add_argument('--image', required=True)
    init.add_argument('--port', required=True, type=int)
    init.add_argument('--openssl', required=True, help='Canonical path to a reviewed Ed25519-capable OpenSSL')
    for name in ('runtime-check','runtime-start'):
        cmd = sub.add_parser(name)
        cmd.add_argument('--home', required=True)
    enroll = sub.add_parser('repository-enroll', help='Create a new explicitly configured OpenShell repository sandbox')
    enroll.add_argument('--config', required=True)
    enroll.add_argument('--state', required=True)
    for name in ('repository-refresh', 'repository-stop'):
        cmd = sub.add_parser(name, help='Fetch with a new single-repository read-only token, or revoke pending tokens')
        cmd.add_argument('--state', required=True)
    for name in ('audit', 'plan', 'apply', 'verify'):
        cmd = sub.add_parser(name, help='Remote GitHub ' + name + ' (explicit host credential required)')
        cmd.add_argument('--admin-token-file', required=True, help='Private trusted-host token file; never passed to worker')
        cmd.add_argument('--output', required=True, help='New receipt in an existing owned 0700 directory')
        if name != 'apply':
            cmd.add_argument('--policy', required=True)
        else:
            cmd.add_argument('--plan', required=True)
            cmd.add_argument('--approve', required=True, help='SHA256 of exact reviewed plan envelope')
            cmd.add_argument('--ack-workflow-review', required=True, help='SHA256 of audit reviewed for compatibility and risks')
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    if args.command == 'prepare':
        result = openshell_adapter.prepare(remote.read_json(args.policy))
        remote.write_new(args.output, result)
        print(json.dumps({'stage': result['stage'], 'sha256': remote.digest(result), 'activation_allowed': False}))
        return 0
    if args.command == 'guide':
        print((ROOT / 'docs/QUICKSTART.md').read_text())
        return 0
    if args.command == 'check-package':
        return subprocess.call([sys.executable, '-B', str(ROOT / 'verify_release.py')], cwd=ROOT)
    if args.command == 'test':
        return subprocess.call([sys.executable, '-B', str(ROOT / 'tests/run.py')], cwd=ROOT)
    if os.name != 'posix':
        raise remote.Refusal('Use the trusted WSL2/Linux controller on Windows; native Windows is unsupported')
    if args.command.startswith('runtime-'):
        import bootstrap
        try:
            if args.command == 'runtime-init':
                result = bootstrap.initialize(args.home,args.bin_dir,args.tools_dir,args.image,args.port,args.openssl)
            elif args.command == 'runtime-check':
                result = bootstrap.check(args.home)
            else:
                return bootstrap.start(args.home)
        except subprocess.SubprocessError:
            raise remote.Refusal('Local bootstrap operation failed or timed out; inspect the new private runtime; do not retry over it') from None
        print(json.dumps(result))
        return 0
    if args.command.startswith('repository-'):
        import repositories
        try:
            result = repositories.enroll(args.config, args.state) if args.command == 'repository-enroll' else repositories.refresh(args.state, stop=args.command == 'repository-stop')
        except (RuntimeError, subprocess.SubprocessError):
            raise remote.Refusal('Repository operation failed; inspect private state and run repository-stop to reconcile pending tokens') from None
        print(json.dumps(result))
        return 0
    if args.command == 'worker':
        forwarded = args.args[1:] if args.args[:1] == ['--'] else args.args
        if '--write' in forwarded:
            raise remote.Refusal('Preview supports read-only worker grants. Write activation needs reviewed workflow/secret/provider remediation; not implemented as a bypassable acknowledgement.')
        # Explicitly do not inherit ambient GitHub/admin credentials into controller or worker subprocess.
        env = {k: v for k, v in os.environ.items() if k not in {'GH_TOKEN', 'GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN'}}
        return subprocess.call([sys.executable, '-B', str(ROOT / 'worker/repo_agent.py'), *forwarded], env=env)
    # Refuse unsafe/occupied receipt paths BEFORE any API effect, including reads.
    out = Path(args.output).absolute()
    if out.exists() or out.is_symlink():
        raise remote.Refusal('Receipt exists; use a fresh output path')
    parent = out.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077 or any(x.is_symlink() for x in out.parents):
        raise remote.Refusal('Create an owned 0700 evidence directory first')
    api = remote.GitHub(args.admin_token_file)
    if args.command in {'audit', 'plan', 'verify'}:
        policy = remote.validate_policy(remote.read_json(args.policy))
        if args.command == 'audit':
            result = remote.audit(api, policy)
        elif args.command == 'verify':
            result = remote.verify(api, policy)
        else:
            audit = remote.audit(api, policy)
            plan = remote.make_plan(policy, audit['snapshot'])
            result = {'plan': plan, 'audit': audit, 'audit_sha256': remote.digest(audit)}
        remote.write_new(out, result)
        print(json.dumps({'output': str(out), 'sha256': remote.digest(result),
                          'audit_sha256': result.get('audit_sha256'), 'changed_remote': False}))
        return 1 if args.command == 'verify' and not result['baseline_verified'] else 0
    envelope = remote.read_json(args.plan)
    if set(envelope) != {'plan', 'audit', 'audit_sha256'} or remote.digest(envelope) != args.approve:
        raise remote.Refusal('Exact plan envelope approval mismatch')
    if envelope['audit_sha256'] != remote.digest(envelope['audit']) or args.ack_workflow_review != envelope['audit_sha256']:
        raise remote.Refusal('Audit review binding mismatch')
    if envelope['audit']['snapshot'] != envelope['plan']['before']:
        raise remote.Refusal('Audit and plan refer to different repository states')
    # Re-read source and metadata to detect changed workflows/consumers after review.
    fresh_audit = remote.audit(api, envelope['plan']['policy'])
    if fresh_audit != envelope['audit']:
        raise remote.Refusal('Audit/source/consumer drift; prepare and review a new plan')
    remote.validate_plan(envelope['plan'], remote.plan_hash(envelope['plan']))
    # Durable intent journal before mutation; append-only, restrictive permissions.
    remote.write_new(out, {'kind': 'apply-journal', 'plan_sha256': args.approve, 'started_at': int(time.time())})
    def record(event):
        with out.open('a') as f:
            f.write(json.dumps(event, sort_keys=True) + '\n')
            f.flush()
            os.fsync(f.fileno())
    try:
        result = remote.apply_plan(api, envelope['plan'], remote.plan_hash(envelope['plan']), record)
        print(json.dumps({'baseline_verified': result['baseline_verified'], 'journal': str(out), 'complete_isolation': False}))
        return 0 if result['baseline_verified'] else 1
    except remote.Refusal as e:
        record({'event': 'stopped', 'reason': str(e), 'automatic_rollback': False})
        raise


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (remote.Refusal, OSError, ValueError, KeyError, TypeError) as exc:
        # Never dump remote payloads, token values or stack-local variables.
        message = str(exc) if isinstance(exc, remote.Refusal) else 'Invalid input or local I/O failure; inspect private evidence'
        print(json.dumps({'status': 'refused', 'reason': message}), file=sys.stderr)
        sys.exit(2)
