"""Model-independent, inference-only TLS gateway. Provider secrets never go to agents.

Strict protocol subsets deliberately reject unsupported features. No generic proxy,
OAuth, account API, hosted tools, stored files, previous conversations or redirects.
"""
import copy
from provider_auth import ProviderAuth, validate_auth
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from remote import Refusal, NoRedirect, private_file, read_json, write_new, digest

MAX_REQUEST = 2 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
ROUTES = {'responses': '/v1/responses', 'chat-completions': '/v1/chat/completions', 'messages': '/v1/messages'}
COMMON_FORBIDDEN = {'mcp_servers', 'connectors', 'previous_response_id', 'conversation', 'container',
                    'file_id', 'image_url', 'file_url', 'document', 'audio', 'video', 'input_file', 'input_image'}


def exact_keys(value, allowed, required=()):
    if not isinstance(value, dict) or set(value) - set(allowed) or not set(required) <= set(value):
        raise Refusal('Unsupported protocol fields or missing required field')


def text(value):
    if not isinstance(value, str):
        raise Refusal('Text-only content required')


def text_content(value, protocol):
    if isinstance(value, str):
        return
    if not isinstance(value, list):
        raise Refusal('Content must be text or text-block list')
    allowed_type = 'text' if protocol != 'responses' else 'input_text'
    for block in value:
        exact_keys(block, {'type', 'text'}, {'type', 'text'})
        if block['type'] not in {allowed_type, 'output_text'}:
            raise Refusal('Remote files, images and account resources are not allowed')
        text(block['text'])


def local_tools(tools, protocol):
    if not isinstance(tools, list) or len(tools) > 128:
        raise Refusal('Invalid tools list')
    for tool in tools:
        if protocol == 'responses':
            exact_keys(tool, {'type', 'name', 'description', 'parameters', 'strict'}, {'type', 'name', 'parameters'})
            if tool['type'] != 'function':
                raise Refusal('Only client-executed function tools are allowed')
        elif protocol == 'chat-completions':
            exact_keys(tool, {'type', 'function'}, {'type', 'function'})
            if tool['type'] != 'function':
                raise Refusal('Hosted tools denied')
            exact_keys(tool['function'], {'name', 'description', 'parameters', 'strict'}, {'name', 'parameters'})
        else:
            exact_keys(tool, {'name', 'description', 'input_schema'}, {'name', 'input_schema'})
        # Schemas are inert tool descriptions; the model may request a LOCAL tool call.
        # Any tool execution remains subject to the repository worker boundary.


def normalize(protocol, body, models, max_tokens):
    if protocol not in ROUTES or not isinstance(body, dict):
        raise Refusal('Unsupported protocol')
    if body.get('model') not in models:
        raise Refusal('Model not explicitly allowed for this session')
    if not body.get('model') or type(max_tokens) is not int or max_tokens <= 0:
        raise Refusal('Invalid model or output budget')
    out = copy.deepcopy(body)
    base = {'model', 'stream', 'temperature', 'top_p', 'tools', 'tool_choice'}
    if protocol == 'responses':
        exact_keys(body, base | {'input', 'instructions', 'max_output_tokens', 'store', 'parallel_tool_calls', 'reasoning'}, {'model', 'input'})
        if body.get('store') not in (None, False):
            raise Refusal('Persistent provider storage denied')
        out['store'] = False
        if 'instructions' in body:
            text(body['instructions'])
        items = body['input']
        if isinstance(items, str):
            pass
        elif isinstance(items, list):
            for item in items:
                kind = item.get('type', 'message') if isinstance(item, dict) else None
                if kind == 'message':
                    exact_keys(item, {'type', 'role', 'content'}, {'role', 'content'})
                    if item['role'] not in {'user', 'assistant', 'system', 'developer'}:
                        raise Refusal('Unsupported message role')
                    text_content(item['content'], protocol)
                elif kind == 'function_call':
                    exact_keys(item, {'type', 'call_id', 'name', 'arguments'}, {'type', 'call_id', 'name', 'arguments'})
                    for key in ('call_id', 'name', 'arguments'):
                        text(item[key])
                elif kind == 'function_call_output':
                    exact_keys(item, {'type', 'call_id', 'output'}, {'type', 'call_id', 'output'})
                    text(item['call_id']); text(item['output'])
                else:
                    raise Refusal('Unsupported response item; account references denied')
        else:
            raise Refusal('Invalid input')
        if 'reasoning' in body:
            exact_keys(body['reasoning'], {'effort', 'summary'})
        budget_key = 'max_output_tokens'
    elif protocol == 'chat-completions':
        exact_keys(body, base | {'messages', 'max_completion_tokens', 'max_tokens', 'store', 'parallel_tool_calls'}, {'model', 'messages'})
        if body.get('store') not in (None, False):
            raise Refusal('Provider storage denied')
        out['store'] = False
        if not isinstance(body['messages'], list):
            raise Refusal('Invalid messages')
        for item in body['messages']:
            exact_keys(item, {'role', 'content', 'tool_calls', 'tool_call_id', 'name'}, {'role'})
            if item['role'] not in {'system', 'developer', 'user', 'assistant', 'tool'}:
                raise Refusal('Invalid role')
            if item.get('content') is not None:
                text_content(item['content'], protocol)
            for call in item.get('tool_calls', []):
                exact_keys(call, {'id', 'type', 'function'}, {'id', 'type', 'function'})
                if call['type'] != 'function':
                    raise Refusal('Hosted tool denied')
                exact_keys(call['function'], {'name', 'arguments'}, {'name', 'arguments'})
        if 'max_tokens' in out and 'max_completion_tokens' in out:
            raise Refusal('Ambiguous token budget')
        budget_key = 'max_tokens' if 'max_tokens' in out else 'max_completion_tokens'
    else:
        exact_keys(body, base | {'messages', 'system', 'max_tokens', 'stop_sequences'}, {'model', 'messages', 'max_tokens'})
        if 'system' in body:
            text_content(body['system'], protocol)
        if not isinstance(body['messages'], list):
            raise Refusal('Invalid messages')
        for item in body['messages']:
            exact_keys(item, {'role', 'content'}, {'role', 'content'})
            if item['role'] not in {'user', 'assistant'}:
                raise Refusal('Invalid role')
            content = item['content']
            if isinstance(content, str):
                continue
            if not isinstance(content, list):
                raise Refusal('Invalid content')
            for block in content:
                kind = block.get('type') if isinstance(block, dict) else None
                if kind == 'text':
                    exact_keys(block, {'type', 'text'}, {'type', 'text'}); text(block['text'])
                elif kind == 'tool_use':
                    exact_keys(block, {'type', 'id', 'name', 'input'}, {'type', 'id', 'name', 'input'})
                elif kind == 'tool_result':
                    exact_keys(block, {'type', 'tool_use_id', 'content', 'is_error'}, {'type', 'tool_use_id', 'content'})
                    text_content(block['content'], protocol)
                else:
                    raise Refusal('Hosted tool, media or account resource denied')
        budget_key = 'max_tokens'
    budget = out.get(budget_key, max_tokens)
    if type(budget) is not int or not 1 <= budget <= max_tokens:
        raise Refusal('Output budget exceeds session limit')
    out[budget_key] = budget
    if 'stream' in out and type(out['stream']) is not bool:
        raise Refusal('Invalid stream flag')
    if 'tools' in body:
        local_tools(body['tools'], protocol)
    if 'tool_choice' in body:
        choice = body['tool_choice']
        if isinstance(choice, str):
            if choice not in {'auto', 'none', 'required', 'any'}:
                raise Refusal('Invalid tool choice')
        elif isinstance(choice, dict):
            # Named function selection is intentionally unsupported until adapter-tested.
            raise Refusal('Named tool selection not supported by strict adapter')
        else:
            raise Refusal('Invalid tool choice')
    return out


def validate_config(config):
    exact_keys(config, {'schema', 'listen', 'port', 'certificate', 'tls_key', 'sessions_dir', 'providers'},
               {'schema', 'listen', 'port', 'certificate', 'tls_key', 'sessions_dir', 'providers'})
    if config['schema'] != 1 or type(config['port']) is not int or not 1024 <= config['port'] <= 65535:
        raise Refusal('Invalid gateway configuration')
    ip = ipaddress.ip_address(config['listen'])
    if ip.version != 4 or not ip.is_private or ip.is_unspecified:
        raise Refusal('Bind a specific private IPv4 address, never a public/wildcard interface')
    for name, provider in config['providers'].items():
        if not re.fullmatch('[a-z0-9-]{1,40}', name):
            raise Refusal('Invalid provider alias')
        exact_keys(provider, {'protocol', 'origin', 'key_file', 'auth_header', 'auth', 'models', 'max_output_tokens'},
                   {'protocol', 'origin', 'models', 'max_output_tokens'})
        url = urllib.parse.urlsplit(provider['origin'])
        if url.scheme != 'https' or not url.hostname or url.username or url.password or url.path or url.query or url.fragment:
            raise Refusal('Upstream must be one explicit HTTPS origin, without credentials or path')
        validate_auth(provider)
        if provider['protocol'] not in ROUTES:
            raise Refusal('Unsupported protocol or credential header')
        if not isinstance(provider['models'], list) or not provider['models'] or any(not isinstance(m, str) or not re.fullmatch('[A-Za-z0-9._:/-]{1,120}', m) for m in provider['models']):
            raise Refusal('Explicit model allowlist required')
        if type(provider['max_output_tokens']) is not int or not 1 <= provider['max_output_tokens'] <= 32768:
            raise Refusal('Invalid output budget')
    return config


def issue_session(config, repo, provider, ttl, requests, output):
    validate_config(config)
    if not re.fullmatch(r'[A-Za-z0-9-]+/[A-Za-z0-9_.-]+', repo) or provider not in config['providers']:
        raise Refusal('Explicit repository/provider required')
    if not 1 <= ttl <= 3600 or not 1 <= requests <= 1000:
        raise Refusal('Session limits out of range')
    session_id = secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    record = {'schema': 1, 'repo': repo, 'provider': provider, 'expires_at': int(time.time()) + ttl,
              'provider_sha256': digest(config['providers'][provider]), 'remaining_requests': requests, 'token_sha256': hashlib.sha256(token.encode()).hexdigest(), 'revoked': False}
    directory = Path(config['sessions_dir'])
    write_new(directory / (session_id + '.json'), record)
    # Delivery file contains only limited gateway authority, never provider credentials.
    write_new(output, {'session_id': session_id, 'repo': repo, 'provider': provider, 'expires_at': record['expires_at'],
                       'gateway_token': session_id + '.' + token})
    return {'session_id': session_id, 'repo': repo, 'provider': provider, 'expires_at': record['expires_at']}


class Broker:
    def __init__(self, config, transport=None):
        self.config = validate_config(config)
        self.lock = threading.Lock()
        self.transport = transport or self.upstream
        self.auth = {name: ProviderAuth(provider) for name, provider in config['providers'].items()}

    def authorize_and_charge(self, credential, path, body):
        if not re.fullmatch(r'[0-9a-f]{32}\.[A-Za-z0-9_-]{43}', credential):
            raise Refusal('Invalid gateway credential')
        session_id, token = credential.split('.')
        with self.lock:
            file = private_file(Path(self.config['sessions_dir']) / (session_id + '.json'))
            session = read_json(file)
            if file.with_suffix('.revoked').exists():
                raise Refusal('Gateway session revoked')
            if session['revoked'] or session['expires_at'] <= time.time() or session['remaining_requests'] <= 0:
                raise Refusal('Gateway session expired, revoked or exhausted')
            if not hmac.compare_digest(session['token_sha256'], hashlib.sha256(token.encode()).hexdigest()):
                raise Refusal('Invalid gateway credential')
            provider = self.config['providers'][session['provider']]
            if session.get('provider_sha256') != digest(provider):
                raise Refusal('Provider binding changed; explicit new authorization required')
            if path != '/' + session['provider'] + ROUTES[provider['protocol']]:
                raise Refusal('Cross-provider or non-inference route denied')
            normalized = normalize(provider['protocol'], body, provider['models'], provider['max_output_tokens'])
            # Persist decrement before inference; failure never forwards the request.
            session['remaining_requests'] -= 1
            temp = file.with_suffix('.new')
            write_new(temp, session)
            os.replace(temp, file)
        return session['provider'], normalized

    def request(self, credential, path, body):
        alias, body = self.authorize_and_charge(credential, path, body)
        return self.transport(alias, body)

    def upstream(self, alias, body):
        provider = self.config['providers'][alias]
        protocol = provider['protocol']
        headers = {'Content-Type': 'application/json', 'Accept': 'text/event-stream' if body.get('stream') else 'application/json'}
        headers.update(self.auth[alias].headers())
        if protocol == 'messages':
            headers['anthropic-version'] = '2023-06-01'
        # Ignore ALL caller headers, org/project overrides, cookies and ambient proxies.
        req = urllib.request.Request(provider['origin'] + ROUTES[protocol], json.dumps(body).encode(), headers, method='POST')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with opener.open(req, timeout=60) as response:
                raw = response.read(MAX_RESPONSE + 1)
                if len(raw) > MAX_RESPONSE:
                    raise Refusal('Provider response exceeds budget')
                kind = response.headers.get_content_type()
                if kind not in {'application/json', 'text/event-stream'}:
                    raise Refusal('Unexpected provider response type')
                return kind, raw
        except (urllib.error.URLError, OSError):
            raise Refusal('Upstream request failed; no automatic retry') from None


def revoke_session(config, session_id):
    if not re.fullmatch('[0-9a-f]{32}', session_id):
        raise Refusal('Invalid session ID')
    p = private_file(Path(config['sessions_dir']) / (session_id + '.json'))
    value = read_json(p)
    value['revoked'] = True
    # Separate irreversible tombstone cannot be overwritten by a concurrent budget update.
    write_new(p.with_suffix('.revoked'), {'revoked': True})
    return {'session_id': session_id, 'revoked': True}


def serve(config):
    broker = Broker(config)
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'
        def log_message(self, *args):
            pass  # No credentials, prompts, paths or response content in access logs.
        def do_POST(self):
            self.connection.settimeout(15)
            try:
                if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) != 1:
                    raise Refusal('Ambiguous framing')
                length = int(self.headers['Content-Length'])
                if not 0 < length <= MAX_REQUEST or self.headers.get_content_type() != 'application/json':
                    raise Refusal('Invalid body size or content type')
                if len(self.headers.get_all('Authorization', [])) != 1:
                    raise Refusal('One gateway authorization header required')
                auth = self.headers['Authorization']
                if not auth.startswith('Bearer '):
                    raise Refusal('Bearer gateway credential required')
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise Refusal('Incomplete request')
                kind, response = broker.request(auth[7:], self.path, json.loads(raw))
                self.send_response(200)
                self.send_header('Content-Type', kind)
                self.send_header('Content-Length', str(len(response)))
                self.end_headers(); self.wfile.write(response)
            except (Refusal, ValueError, KeyError, TypeError, OSError, RecursionError):
                self.send_error(403, 'Gateway refused request')
        def do_GET(self):
            self.send_error(405, 'Inference POST only')
    server = http.server.HTTPServer((config['listen'], config['port']), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(private_file(config['certificate'])), str(private_file(config['tls_key'])))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
