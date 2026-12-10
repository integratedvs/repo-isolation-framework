"""Deterministic OpenShell 0.1.11 policy compiler. No model or vendor model IDs."""
import copy
import ipaddress
import re
from remote import Refusal, digest

BACKEND_VERSION = '0.1.11'
REQUIRED_CONTROLS = (
    'backend_identity', 'kernel_boundary', 'no_host_mounts', 'no_host_credentials',
    'effective_policy', 'filesystem_denials', 'network_denials', 'github_scope_denials',
    'provider_endpoint_binding', 'provider_resource_denials', 'stop_revocation',
    'remote_branch_rules', 'workflow_privilege_review', 'existing_environment_preservation',
)


def keys(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise Refusal('Unknown or missing strict-profile field')


def validate(policy):
    keys(policy, {'schema', 'repository', 'repository_id', 'sibling_repository', 'backend', 'image',
                  'binaries', 'inference', 'github_permissions'})
    if policy['schema'] != 1 or policy['backend'] != {'name': 'openshell', 'version': BACKEND_VERSION, 'driver': 'vm'}:
        raise Refusal('Unsupported backend/version/driver; no silent fallback')
    if type(policy['repository_id']) is not int or policy['repository_id'] <= 0:
        raise Refusal('Numeric repository identity required')
    for key in ('repository', 'sibling_repository'):
        if not isinstance(policy[key], str) or not re.fullmatch('[A-Za-z0-9-]+/[A-Za-z0-9_.-]+', policy[key]) or policy[key].split('/')[1] in {'.', '..'}:
            raise Refusal('Invalid repository')
    if policy['repository'].lower() == policy['sibling_repository'].lower():
        raise Refusal('Independent private sibling negative control required')
    if policy['github_permissions'] != {'contents': 'read', 'metadata': 'read'}:
        raise Refusal('First strict release is read-only; write authority needs a separate tested proposal channel')
    if not isinstance(policy['image'], str) or not re.fullmatch(r'[a-z0-9][a-z0-9./:_-]+@sha256:[0-9a-f]{64}', policy['image']):
        raise Refusal('Immutable reviewed image digest required')
    if not isinstance(policy['binaries'], list) or not policy['binaries'] or len(set(policy['binaries'])) != len(policy['binaries']):
        raise Refusal('Explicit executable paths required')
    for path in policy['binaries']:
        if not re.fullmatch(r'/(usr/(local/)?bin|bin)/[A-Za-z0-9._+-]+', path):
            raise Refusal('Binaries must be explicit immutable-image paths; no writable paths or globs')
    keys(policy['inference'], {'gateway_host', 'gateway_port', 'allowed_ips', 'protocol', 'route'})
    inference = policy['inference']
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', inference['gateway_host']) or '.' not in inference['gateway_host']:
        raise Refusal('Exact gateway hostname required')
    if type(inference['gateway_port']) is not int or not 1024 <= inference['gateway_port'] <= 65535:
        raise Refusal('Explicit unprivileged TLS gateway port required')
    if inference['protocol'] not in {'responses', 'messages', 'chat-completions'}:
        raise Refusal('Protocol adapter not implemented')
    if not re.fullmatch(r'/[a-z0-9-]+/v1/(responses|messages|chat/completions)', inference['route']):
        raise Refusal('Exact inference route required')
    expected_tail = {'responses': '/responses', 'messages': '/messages', 'chat-completions': '/chat/completions'}[inference['protocol']]
    if not inference['route'].endswith(expected_tail):
        raise Refusal('Protocol and route mismatch')
    if not isinstance(inference['allowed_ips'], list) or not inference['allowed_ips']:
        raise Refusal('Explicit gateway address pins required')
    for item in inference['allowed_ips']:
        ip = ipaddress.ip_address(item)
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise Refusal('Forbidden gateway address')
    return policy


def compile_policy(policy):
    validate(policy)
    repo = policy['repository']
    bins = [{'path': x} for x in sorted(policy['binaries'])]
    network = {
        'github_repository_read': {'binaries': bins, 'endpoints': [{
            'host': 'api.github.com', 'port': 443, 'protocol': 'rest', 'enforcement': 'enforce',
            'rules': [{'allow': {'method': 'GET', 'path': '/repos/' + repo}},
                      {'allow': {'method': 'GET', 'path': '/repos/' + repo + '/**'}}]}]},
        'git_fetch_only': {'binaries': bins, 'endpoints': [{
            'host': 'github.com', 'port': 443, 'protocol': 'rest', 'enforcement': 'enforce',
            'rules': [{'allow': {'method': 'GET', 'path': '/' + repo + '.git/info/refs', 'query': {'service': 'git-upload-pack'}}},
                      {'allow': {'method': 'POST', 'path': '/' + repo + '.git/git-upload-pack'}}]}]},
        'inference_only': {'binaries': bins, 'endpoints': [{
            'host': policy['inference']['gateway_host'], 'port': policy['inference']['gateway_port'],
            'allowed_ips': sorted(policy['inference']['allowed_ips']), 'protocol': 'rest', 'enforcement': 'enforce',
            'rules': [{'allow': {'method': 'POST', 'path': policy['inference']['route']}}]}]},
    }
    result = {'version': 1, 'filesystem_policy': {'include_workdir': False,
              'read_only': ['/usr', '/lib', '/bin', '/etc'], 'read_write': ['/sandbox', '/tmp', '/dev/null']},
              'landlock': {'compatibility': 'hard_requirement'},
              'process': {'run_as_user': 'sandbox', 'run_as_group': 'sandbox'}, 'network_policies': network}
    return result


def prepare(policy):
    compiled = compile_policy(policy)
    # No timestamps/randomness in compilation; stable hashes for identical canonical inputs.
    return {'schema': 1, 'backend': copy.deepcopy(policy['backend']), 'policy_sha256': digest(policy),
            'compiled_sha256': digest(compiled), 'compiled_policy': compiled,
            'activation_allowed': False, 'stage': 'PREPARED',
            'controls': {name: {'status': 'UNVERIFIED'} for name in REQUIRED_CONTROLS},
            'required_checks': ['Exact binary and image identities', 'OpenShell policy lint and effective-policy readback',
                                'Fresh microVM positive and negative controls', 'Protected remote pilot acceptance',
                                'Inference gateway request-body controls and client compatibility']}


def decision(observations):
    """Deterministic reduction of trusted verifier outcomes; not an evidence authenticator.

    Call only inside a trusted verifier after it validates evidence/source/identity.
    No CLI accepts arbitrary user-authored PASS statements as activation authority.
    """
    keys(observations, REQUIRED_CONTROLS)
    if any(v not in {'PASS', 'FAIL', 'UNVERIFIED'} for v in observations.values()):
        raise Refusal('Invalid verifier outcome')
    if 'FAIL' in observations.values():
        return 'FAIL'
    if 'UNVERIFIED' in observations.values():
        return 'UNVERIFIED'
    return 'PASS'
