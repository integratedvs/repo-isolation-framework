"""Trusted-host GitHub policy engine. No ambient auth, redirects or mutation retries."""
import base64
import copy
import hashlib
import json
import os
import re
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = '0.3.0-preview.1'
API_VERSION = '2026-03-10'
RULE_NAME = 'repo-isolation-framework-default-v1'
MAX_BYTES = 4 * 1024 * 1024

class Refusal(Exception):
    pass

class APIError(Refusal):
    def __init__(self, status):
        self.status = status
        super().__init__('GitHub HTTP %s; no response body or credentials logged' % status)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def private_file(path):
    p = Path(path).absolute()
    for parent in [p, *p.parents]:
        if parent.is_symlink():
            raise Refusal('Symlink credential/state paths are refused')
    s = p.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise Refusal('Credential/state file must be an owned regular file with mode 0600')
    if s.st_size > MAX_BYTES:
        raise Refusal('Input too large')
    return p


def read_json(path):
    p = Path(path)
    if p.is_symlink() or p.stat().st_size > MAX_BYTES:
        raise Refusal('Unsafe or oversized input')
    return json.loads(p.read_text())


def write_new(path, value):
    p = Path(path).absolute()
    for parent in p.parents:
        if parent.is_symlink():
            raise Refusal('Symlink output parent refused')
    # A user chooses a private output directory; never silently change its permissions.
    parent = p.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise Refusal('Output parent must be owned and mode 0700')
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(value, f, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GitHub:
    def __init__(self, token_file):
        self.token = private_file(token_file).read_text().strip()
        if not self.token or any(c.isspace() for c in self.token):
            raise Refusal('Invalid credential file')
        # Ignore ambient proxy and netrc settings. Fixed public GitHub endpoint only.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, method, path, body=None):
        if not path.startswith('/') or path.startswith('//') or any(c in path for c in '\r\n#'):
            raise Refusal('Invalid API path')
        headers = {'Authorization': 'Bearer ' + self.token, 'Accept': 'application/vnd.github+json',
                   'X-GitHub-Api-Version': API_VERSION, 'User-Agent': 'repo-isolation-framework/' + VERSION}
        data = None if body is None else json.dumps(body).encode()
        if data is not None:
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request('https://api.github.com' + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=30) as response:
                raw = response.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise Refusal('API response exceeds bounded size')
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raise APIError(e.code) from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            raise Refusal('Transport/parse failure; mutation outcome may be unknown; inspect before retry') from None

    def pages(self, path, key=None):
        result = []
        for page in range(1, 101):
            sep = '&' if '?' in path else '?'
            data = self.request('GET', path + sep + 'per_page=100&page=' + str(page))
            rows = data if key is None else data[key]
            if not isinstance(rows, list):
                raise Refusal('Unexpected pagination shape')
            result.extend(rows)
            if len(rows) < 100:
                return result
        raise Refusal('Pagination limit reached; refusing incomplete inventory')


def validate_policy(p):
    if set(p) != {'version', 'repositories', 'required_checks', 'review_count', 'require_code_owner_review'} or p['version'] != 1:
        raise Refusal('Unsupported policy schema')
    repos = p['repositories']
    if not isinstance(repos, list) or not 1 <= len(repos) <= 100 or len({r.lower() for r in repos}) != len(repos):
        raise Refusal('Use 1..100 distinct explicit repositories')
    for repo in repos:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+', repo) or repo.split('/')[1] in {'.', '..'}:
            raise Refusal('Invalid repository name')
    if type(p['review_count']) is not int or not 1 <= p['review_count'] <= 6 or type(p['require_code_owner_review']) is not bool:
        raise Refusal('At least one independent review is required')
    if not isinstance(p['required_checks'], dict) or set(p['required_checks']) != set(repos):
        raise Refusal('Specify check list explicitly for each repository')
    for checks in p['required_checks'].values():
        if not isinstance(checks, list) or len(checks) > 100:
            raise Refusal('Invalid checks')
        for c in checks:
            if set(c) != {'context', 'integration_id'} or not isinstance(c['context'], str) or not 1 <= len(c['context']) <= 200 or any(ord(x) < 32 for x in c['context']):
                raise Refusal('Invalid check context')
            if type(c['integration_id']) is not int or c['integration_id'] <= 0:
                raise Refusal('Bind required checks to an explicit GitHub App ID')
        if len({c['context'] for c in checks}) != len(checks):
            raise Refusal('Duplicate checks')
    return p


def rule_body(p, repo):
    rules = [{'type': 'deletion'}, {'type': 'non_fast_forward'}, {'type': 'pull_request', 'parameters': {
        'required_approving_review_count': p['review_count'], 'dismiss_stale_reviews_on_push': True,
        'require_code_owner_review': p['require_code_owner_review'], 'require_last_push_approval': True,
        'required_review_thread_resolution': True}}]
    if p['required_checks'][repo]:
        rules.append({'type': 'required_status_checks', 'parameters': {
            'strict_required_status_checks_policy': True,
            'required_status_checks': p['required_checks'][repo]}})
    return {'name': RULE_NAME, 'target': 'branch', 'enforcement': 'active', 'bypass_actors': [],
            'conditions': {'ref_name': {'include': ['~DEFAULT_BRANCH'], 'exclude': []}}, 'rules': rules}


def canonical_rule(rule):
    return {k: rule.get(k) for k in ('name', 'target', 'enforcement', 'bypass_actors', 'conditions', 'rules')}


def rule_matches(actual, expected):
    # Rules may be returned in a different order; unknown parameters are never discarded.
    a, e = canonical_rule(actual), copy.deepcopy(expected)
    a['rules'] = sorted(a.get('rules') or [], key=lambda r: r['type'])
    e['rules'] = sorted(e['rules'], key=lambda r: r['type'])
    return a == e


def inventory(api, p):
    validate_policy(p)
    actor = api.request('GET', '/user')
    result = {'actor': {'id': actor['id'], 'login': actor['login']}, 'repositories': {}}
    for name in p['repositories']:
        root = '/repos/' + name
        r = api.request('GET', root)
        if r['full_name'].lower() != name.lower() or r.get('archived') or r.get('disabled') or not r.get('permissions', {}).get('admin'):
            raise Refusal('Repository identity/admin/active check failed')
        rows = api.pages(root + '/rulesets?includes_parents=true')
        # Fetch all rule details including inherited rules. Lack of visibility fails closed.
        rules = [api.request('GET', root + '/rulesets/' + str(x['id'])) for x in rows]
        result['repositories'][name] = {
            'id': r['id'], 'full_name': r['full_name'], 'visibility': r['visibility'],
            'default_branch': r['default_branch'], 'rulesets': rules,
            'workflow_permissions': api.request('GET', root + '/actions/permissions/workflow')}
    return result


def projection(snapshot):
    # Exclude volatile counters, timestamps and rule API links; preserve all policy semantics.
    out = copy.deepcopy(snapshot)
    for r in out['repositories'].values():
        r['rulesets'] = sorted([{'id': x['id'], 'source': x.get('source'),
            'source_type': x.get('source_type'), **canonical_rule(x)} for x in r['rulesets']], key=lambda x: x['id'])
    return out


def make_plan(p, snapshot, now=None):
    validate_policy(p)
    ops = []
    gaps = []
    for repo in p['repositories']:
        root = '/repos/' + repo
        state = snapshot['repositories'][repo]
        wanted = rule_body(p, repo)
        managed = [r for r in state['rulesets'] if r.get('name') == RULE_NAME]
        if len(managed) > 1 or (managed and (managed[0].get('source_type') != 'Repository' or managed[0].get('source', '').lower() != repo.lower() or not rule_matches(managed[0], wanted))):
            raise Refusal('Existing framework-named ruleset differs; no automatic adoption, weakening or overwrite')
        if not managed:
            ops.append({'repo': repo, 'method': 'POST', 'path': root + '/rulesets', 'body': wanted})
        desired = {'default_workflow_permissions': 'read', 'can_approve_pull_request_reviews': False}
        if any(state['workflow_permissions'].get(k) != v for k, v in desired.items()):
            ops.append({'repo': repo, 'method': 'PUT', 'path': root + '/actions/permissions/workflow', 'body': desired})
        if not p['required_checks'][repo]:
            gaps.append({'repo': repo, 'gap': 'No required CI checks configured; supply exact observed contexts and App IDs'})
    return {'schema': 1, 'tool_version': VERSION, 'created_at': int(time.time() if now is None else now),
            'policy': p, 'before': projection(snapshot), 'operations': ops, 'gaps': gaps,
            'scope': 'default-branch-and-actions-baseline-only',
            'warnings': ['Changing Actions defaults can break jobs relying on implicit write permission; review workflow audit before approval.',
                         'Review rules require another authorized reviewer; solo maintainers may be blocked.',
                         'No existing rules, grants, credentials, workflows, runners or provider connectors will be removed.']}


def plan_hash(plan):
    return digest(plan)


def validate_plan(plan, approved_hash, now=None):
    if plan_hash(plan) != approved_hash:
        raise Refusal('Approval digest does not match exact plan')
    age = (time.time() if now is None else now) - plan['created_at']
    if not 0 <= age <= 3600:
        raise Refusal('Plan expired or future-dated; obtain fresh inventory and review')
    rebuilt = make_plan(plan['policy'], plan['before'], now=plan['created_at'])
    if plan != rebuilt:
        raise Refusal('Plan contains non-generated fields or operations')


def apply_plan(api, plan, approved_hash, record, now=None):
    validate_plan(plan, approved_hash, now)
    current = inventory(api, plan['policy'])
    if projection(current) != plan['before']:
        raise Refusal('Remote identity, actor or configuration drift; no writes performed')
    # All targets preflight before any mutation. Recheck each target immediately before its operation.
    record({'event': 'preflight', 'plan_sha256': approved_hash, 'status': 'passed'})
    for i, op in enumerate(plan['operations']):
        record({'event': 'intent', 'operation': i, 'path': op['path'], 'method': op['method']})
        # GitHub does not expose a cross-endpoint transaction or CAS for these settings.
        fresh = inventory(api, plan['policy'])
        if projection(fresh) != projection(current):
            raise Refusal('Concurrent remote drift; partial effects possible; no automatic rollback')
        try:
            response = api.request(op['method'], op['path'], op['body'])
        except Refusal:
            record({'event': 'unconfirmed', 'operation': i, 'status': 'inspect-remote-before-any-retry'})
            raise
        if op['method'] == 'POST':
            if not isinstance(response, dict) or not rule_matches(response, op['body']):
                raise Refusal('Creation response mismatch; stop and inspect')
            current['repositories'][op['repo']]['rulesets'].append(response)
        else:
            current['repositories'][op['repo']]['workflow_permissions'] = op['body']
        observed = inventory(api, plan['policy'])
        if projection(observed) != projection(current):
            record({'event': 'verification-failed', 'operation': i})
            raise Refusal('Readback mismatch; partial effects possible; no automatic rollback')
        record({'event': 'verified', 'operation': i})
    report = verify(api, plan['policy'])
    record({'event': 'complete', 'report': report})
    return report


def verify(api, p):
    state = inventory(api, p)
    remaining = make_plan(p, state)['operations']
    effective = {}
    for repo in p['repositories']:
        branch = urllib.parse.quote(state['repositories'][repo]['default_branch'], safe='')
        rows = api.pages('/repos/' + repo + '/rules/branches/' + branch)
        # Confirm the ruleset is active for the actual default branch, not just present in configuration.
        matches = [x for x in state['repositories'][repo]['rulesets'] if x.get('name') == RULE_NAME and rule_matches(x, rule_body(p, repo))]
        expected_types = {x['type'] for x in rule_body(p, repo)['rules']}
        effective[repo] = bool(matches) and expected_types <= {x['type'] for x in rows if x.get('ruleset_id') == matches[0]['id']}
    return {'schema': 1, 'verified_at': int(time.time()), 'policy_sha256': digest(p),
            'baseline_verified': not remaining and all(effective.values()),
            'effective_default_branch_rules': effective, 'remaining_operations': remaining,
            'complete_isolation': False,
            'unresolved': ['Workflow/secret/runner/environment review', 'Provider-account and hosted-connector scope',
                           'Organization membership, other credentials and cloud IAM', 'Live positive controls and cross-repository denials'],
            'snapshot': projection(state)}


def workflow_findings(text):
    # Conservative triage, NOT a YAML parser or workflow security proof.
    findings = []
    for name, pattern in [
        ('privileged-trigger', r'\b(pull_request_target|workflow_run|repository_dispatch)\b'),
        ('self-hosted-runner', r'\bself-hosted\b'),
        ('write-permissions', r'\bwrite-all\b|:\s*write\b'),
        ('secret-consumer', r'\bsecrets\s*[.\[]'),
        ('oidc-consumer', r'\bid-token\s*:'),
        ('expression-injection-review', r'github\.event\.(issue|pull_request|comment|head_commit)'),
        ('environment-consumer', r'\benvironment\s*:')]:
        if re.search(pattern, text):
            findings.append(name)
    for use in re.findall(r'\buses\s*:\s*[\'"]?([^\s\'"#]+)', text):
        if not use.startswith('./') and not re.search(r'@[0-9a-fA-F]{40}$', use) and not re.search(r'@sha256:[0-9a-f]{64}$', use):
            findings.append('unpinned-action-or-reusable-workflow')
    return sorted(set(findings))


def audit(api, p):
    state = inventory(api, p)
    reports = {}
    for repo, info in state['repositories'].items():
        root = '/repos/' + repo
        report = {'metadata': {}, 'workflows': [], 'unknown': []}
        for label, path, key in [('secrets', '/actions/secrets', 'secrets'), ('deploy_keys', '/keys', None),
                                 ('runners', '/actions/runners', 'runners'), ('environments', '/environments', 'environments'),
                                 ('collaborators', '/collaborators?affiliation=all', None)]:
            try:
                values = api.pages(root + path, key)
                # Never retain secret values, public keys, environment URLs or arbitrary API payloads.
                fields = {'secrets': ('name',), 'deploy_keys': ('id', 'read_only'),
                          'runners': ('id', 'status', 'busy'), 'environments': ('id', 'name', 'protection_rules'),
                          'collaborators': ('id', 'login', 'role_name')}[label]
                report['metadata'][label] = [{k: v[k] for k in fields if k in v} for v in values]
            except APIError as e:
                report['unknown'].append({'area': label, 'status': e.status})
        try:
            branch = api.request('GET', root + '/branches/' + urllib.parse.quote(info['default_branch'], safe=''))
            sha = branch['commit']['sha']
            if not re.fullmatch('[0-9a-f]{40}', sha):
                raise Refusal('Invalid source SHA')
            report['source_sha'] = sha
            files = api.request('GET', root + '/contents/.github/workflows?ref=' + sha)
            if not isinstance(files, list):
                raise Refusal('Workflow directory shape mismatch')
            for file in files:
                if file['type'] != 'file' or not file['name'].endswith(('.yml', '.yaml')):
                    continue
                path = '.github/workflows/' + file['name']
                if '/' in file['name'] or '\\' in file['name']:
                    raise Refusal('Invalid workflow filename')
                blob = api.request('GET', root + '/contents/' + urllib.parse.quote(path, safe='/') + '?ref=' + sha)
                if blob.get('encoding') != 'base64' or blob.get('type') != 'file':
                    raise Refusal('Workflow content unavailable')
                raw = base64.b64decode(blob['content'])
                if len(raw) > 1024 * 1024:
                    raise Refusal('Workflow too large')
                report['workflows'].append({'path': path, 'sha256': hashlib.sha256(raw).hexdigest(),
                                           'review_flags': workflow_findings(raw.decode())})
        except APIError as e:
            report['unknown'].append({'area': 'workflow-source', 'status': e.status})
        report['review_required'] = True
        reports[repo] = report
    return {'schema': 1, 'kind': 'metadata-and-workflow-triage-not-certification', 'snapshot': projection(state),
            'repositories': reports, 'complete_isolation': False}
