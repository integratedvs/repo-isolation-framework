"""Host-only authentication adapters; no ambient credentials or fallback.

JWT claim checks here are preflight constraints, NOT signature verification.
The pinned provider exchange endpoint verifies signatures against its trust rule.
"""
import base64
import json
import re
import threading
import time
import urllib.request
from remote import Refusal, NoRedirect, private_file

FIELDS = {'type', 'identity_token_file', 'issuer', 'subject', 'audience',
          'organization_id', 'workspace_id', 'service_account_id', 'federation_rule_id'}

def validate_auth(provider):
    auth = provider.get('auth')
    if auth is None:
        if set(('key_file', 'auth_header')) - provider.keys() or provider.get('auth_header') not in {'bearer', 'x-api-key'}:
            raise Refusal('Explicit key authentication required')
        return
    if 'key_file' in provider or 'auth_header' in provider:
        raise Refusal('Mixed authentication modes refused')
    if not isinstance(auth, dict) or set(auth) != FIELDS or auth.get('type') != 'anthropic-wif':
        raise Refusal('Unsupported authentication adapter or configuration')
    if provider['origin'] != 'https://api.anthropic.com' or provider['protocol'] != 'messages':
        raise Refusal('Federation adapter requires its pinned provider origin/protocol')
    if any(not isinstance(v, str) or not v or any(ord(c) < 33 for c in v) for v in auth.values()):
        raise Refusal('Invalid federation binding')
    if any('*' in auth[k] for k in ('issuer','subject','audience')):
        raise Refusal('Exact identity bindings required')
    for key,prefix in [('workspace_id','wrkspc_'),('service_account_id','svac_'),('federation_rule_id','fdrl_')]:
        if not re.fullmatch(prefix + '[A-Za-z0-9_-]+', auth[key]):
            raise Refusal('Explicit federation resource ID required')
    if not re.fullmatch('[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}',auth['organization_id']):
        raise Refusal('Organization UUID required')

class ProviderAuth:
    def __init__(self, provider, exchange=None, clock=time.time):
        validate_auth(provider)
        self.provider = provider
        self.exchange = exchange or self._exchange
        self.clock = clock
        self.lock = threading.Lock()
        self.cached = None

    def headers(self):
        with self.lock:
            a = self.provider.get('auth')
            if a is None:
                key = private_file(self.provider['key_file']).read_text().strip()
                if not key or any(c.isspace() for c in key):
                    raise Refusal('Invalid provider key')
                return {'Authorization': 'Bearer ' + key} if self.provider['auth_header'] == 'bearer' else {'x-api-key': key}
            now = self.clock()
            if self.cached and now < self.cached[1] - 30:
                return {'Authorization': 'Bearer ' + self.cached[0]}
            self.cached = None  # Failed refresh never uses stale credentials.
            try:
                raw = private_file(a['identity_token_file']).read_text().strip()
                if len(raw) > 16384 or not re.fullmatch(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', raw):
                    raise ValueError()
                head, payload, _ = raw.split('.')
                decode = lambda x: json.loads(base64.urlsafe_b64decode(x + '=' * (-len(x) % 4)))
                h, c = decode(head), decode(payload)
                if h.get('alg') not in {'RS256','ES256'} or any(c.get(k) != a[v] for k,v in [('iss','issuer'),('sub','subject'),('aud','audience')]):
                    raise ValueError()
                if type(c.get('exp')) not in (int,float) or not now + 30 < c['exp'] <= now + 3600:
                    raise ValueError()
                if type(c.get('nbf',0)) not in (int,float) or c.get('nbf',0) > now:
                    raise ValueError()
                request = {k:a[k] for k in ('organization_id','workspace_id','service_account_id','federation_rule_id')}
                request.update(grant_type='urn:ietf:params:oauth:grant-type:jwt-bearer', assertion=raw)
                result = self.exchange(request)
                token, ttl = result['access_token'], result['expires_in']
                if result.get('token_type') != 'Bearer' or result.get('scope') != 'workspace:inference':
                    raise ValueError()
                if type(ttl) is not int or not 60 <= ttl <= 600:
                    raise ValueError()
                if not isinstance(token,str) or not re.fullmatch(r'sk-ant-oat01-[A-Za-z0-9_-]+',token):
                    raise ValueError()
                self.cached = (token, min(now + ttl, c['exp']))
                return {'Authorization': 'Bearer ' + token}
            except Exception:
                raise Refusal('Federation refused; no credential fallback or automatic retry') from None

    @staticmethod
    def _exchange(body):
        req = urllib.request.Request('https://api.anthropic.com/v1/oauth/token',
            json.dumps(body).encode(), {'Content-Type':'application/json'}, method='POST')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(req, timeout=20) as response:
            raw = response.read(16385)
            if len(raw) > 16384 or response.headers.get_content_type() != 'application/json':
                raise Refusal('Invalid exchange response')
            return json.loads(raw)
