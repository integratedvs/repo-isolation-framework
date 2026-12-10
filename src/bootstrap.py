"""Explicit fresh-runtime bootstrap for the pinned OpenShell macOS/Linux backend."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid
from remote import Refusal

BINARIES = ('openshell','openshell-gateway','openshell-driver-vm','openshell-prover')

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def path_check(path, private=False):
    p=Path(path)
    if not p.is_absolute() or any(x.is_symlink() for x in [p,*p.parents]):
        raise Refusal('Use an absolute canonical path without symlink ancestors')
    s=p.stat()
    if s.st_uid not in (0,os.getuid()) or s.st_mode & (0o077 if private else 0o022):
        raise Refusal('Runtime files must be private; tools must be trusted and not writable by others')
    return p


def short_home(home):
    p=Path(home)
    if not p.is_absolute() or any(x.is_symlink() for x in [p,*p.parents]):
        raise Refusal('Choose an absolute canonical runtime path')
    # Reserve room for VM socket names; conservative across macOS and Linux.
    if len(os.fsencode(str(p)))>60:
        raise Refusal('Runtime home exceeds 60 bytes; choose a short private path for Unix sockets')
    return p


def save(path, value):
    data=json.dumps(value,indent=2)+'\n' if not isinstance(value,str) else value
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f:f.write(data)


def config_text(home,image):
    q=lambda x:json.dumps(str(x))
    return f'''[openshell]
version = 2
[openshell.gateway]
name = "repository-framework-pilot"
compute_driver = "vm"
guest_tls_ca = {q(home/'tls/ca.crt')}
[openshell.drivers.vm]
state_dir = {q(home/'vm')}
default_image = {q(image)}
vcpus = 2
mem_mib = 2048
overlay_disk_mib = 4096
allow_driver_config = false
enable_bind_mounts = false
[openshell.supervisor.network]
additional_ca_bundle = {q(home/'tls/ca.crt')}
'''



# Explicit profiles avoid host OpenSSL defaults and pass strict RFC 5280 checks.
REQUEST_CONFIG = "[req]\nprompt = no\ndistinguished_name = dn\n[dn]\nCN = repository-pilot\n"
CA_CONFIG = REQUEST_CONFIG + "[ca_extensions]\n" + "\n".join([
    "basicConstraints = critical,CA:true,pathlen:0",
    "keyUsage = critical,keyCertSign,cRLSign",
    "subjectKeyIdentifier = hash",
    "authorityKeyIdentifier = keyid:always",
]) + "\n"


def leaf_extensions(kind):
    if kind not in ('server','client'):
        raise Refusal('Unknown TLS certificate role')
    lines = ['basicConstraints = critical,CA:false',
             'keyUsage = critical,digitalSignature' + (',keyEncipherment' if kind == 'server' else ''),
             'extendedKeyUsage = ' + ('serverAuth' if kind == 'server' else 'clientAuth'),
             'subjectKeyIdentifier = hash', 'authorityKeyIdentifier = keyid,issuer']
    if kind == 'server':
        lines.append('subjectAltName = DNS:localhost,DNS:openshell,DNS:host.openshell.internal,IP:127.0.0.1')
    return '\n'.join(lines) + '\n'


def verify_certificates(crypto, home):
    for kind, purpose in [('server','sslserver'),('client','sslclient')]:
        args=[str(crypto),'verify','-x509_strict','-CAfile',str(home/'tls/ca.crt'),'-purpose',purpose]
        if kind == 'server':args += ['-verify_hostname','localhost']
        args += [str(home/'tls'/kind/'tls.crt')]
        p=subprocess.run(args,env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=15)
        if p.returncode:
            raise Refusal('Strict TLS chain, role or hostname validation failed; do not weaken verification or modify an existing runtime')


def initialize(home,bin_dir,tools_dir,image,port,openssl_path):
    if sys.platform not in ('darwin','linux'):
        raise Refusal('Use a trusted macOS/Linux controller; native Windows unsupported')
    h=short_home(home)
    if h.exists() or h.is_symlink():
        raise Refusal('Runtime home already exists; never overwrite or adopt an environment')
    path_check(h.parent)
    if type(port) is not int or not 1024<=port<=65535:
        raise Refusal('An explicit unprivileged port is required')
    if not re.fullmatch(r'[a-z0-9][a-z0-9./:_-]+@sha256:[0-9a-f]{64}',image):
        raise Refusal('Approved immutable image digest required')
    b=path_check(bin_dir);t=path_check(tools_dir)
    tools={}
    for name in BINARIES:
        p=path_check(b/name)
        if not p.is_file() or not os.access(p,os.X_OK):raise Refusal('Required OpenShell executable missing')
        tools[name]={'path':str(p),'sha256':digest(p)}
    for name in ('bin','sbin'):path_check(t/name)
    # Operator selects a reviewed Ed25519-capable OpenSSL, never ambient PATH.
    openssl=path_check(openssl_path)
    if not openssl.is_file() or not os.access(openssl,os.X_OK):raise Refusal('Explicit OpenSSL executable required')
    h.mkdir(mode=0o700)
    save(h/'BOOTSTRAP-INTENT.json',{'stage':'initializing','version':'0.1.11','network_calls':0})
    for name in ('tls/server','tls/client','tls/jwt','config/openshell/gateways/openshell/mtls','state','cache','data','docker-config'):
        (h/name).mkdir(parents=True,exist_ok=True,mode=0o700)
    def run(args):
        p=subprocess.run([str(openssl),*args],env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=60)
        if p.returncode:raise Refusal('Local TLS/signing generation failed; retain partial fresh runtime for inspection')
    tls=h/'tls'
    # OpenSSL output files inherit restrictive umask, even on generation failure.
    mask=os.umask(0o077)
    try:
        save(tls/'request.cnf',REQUEST_CONFIG)
        save(tls/'ca.cnf',CA_CONFIG)
        run(['req','-config',str(tls/'ca.cnf'),'-extensions','ca_extensions','-sha256','-x509','-newkey','rsa:2048','-nodes','-keyout',str(tls/'ca.key'),'-out',str(tls/'ca.crt'),'-days','7','-subj','/CN=repository-pilot-ca'])
        for kind,usage,subject in [('server','serverAuth','/CN=localhost'),('client','clientAuth','/CN=openshell-client/OU=openshell-user')]:
            run(['req','-config',str(tls/'request.cnf'),'-sha256','-newkey','rsa:2048','-nodes','-keyout',str(tls/kind/'tls.key'),'-out',str(tls/kind/'request.csr'),'-subj',subject])
            save(tls/kind/'extensions',leaf_extensions(kind))
            run(['x509','-sha256','-req','-in',str(tls/kind/'request.csr'),'-CA',str(tls/'ca.crt'),'-CAkey',str(tls/'ca.key'),'-CAcreateserial','-out',str(tls/kind/'tls.crt'),'-days','7','-extfile',str(tls/kind/'extensions')])
        run(['genpkey','-algorithm','ED25519','-out',str(tls/'jwt/signing.pem')])
        run(['pkey','-in',str(tls/'jwt/signing.pem'),'-pubout','-out',str(tls/'jwt/public.pem')])
        save(tls/'jwt/kid',str(uuid.uuid4()))
        mtls=h/'config/openshell/gateways/openshell/mtls'
        for src,dst in [(tls/'ca.crt',mtls/'ca.crt'),(tls/'client/tls.crt',mtls/'tls.crt'),(tls/'client/tls.key',mtls/'tls.key')]:save(dst,src.read_text())
        save(h/'config/openshell/gateways/openshell/metadata.json',{'name':'openshell','gateway_endpoint':f'https://localhost:{port}','is_remote':False,'gateway_port':0,'auth_mode':'mtls'})
        save(h/'config/openshell/active_gateway','openshell')
        save(h/'gateway.toml',config_text(h,image))
        hashes={str(p.relative_to(h)):digest(p) for p in h.rglob('*') if p.is_file() and p.name!='BOOTSTRAP-INTENT.json'}
        save(h/'bootstrap.json',{'schema':1,'backend_version':'0.1.11','home':str(h),'port':port,'image':image,'tools_dir':str(t),'tools':tools,'crypto':{'path':str(openssl),'sha256':digest(openssl)},'files':hashes})
    finally:os.umask(mask)
    return check(h)


def check(home):
    h=short_home(home);path_check(h,True)
    manifest=path_check(h/'bootstrap.json',True)
    c=json.loads(manifest.read_text())
    if c.get('schema')!=1 or c.get('backend_version')!='0.1.11' or c.get('home')!=str(h):
        raise Refusal('Bootstrap identity mismatch')
    required={'tls/jwt/signing.pem','tls/jwt/public.pem','tls/jwt/kid','tls/server/tls.key','tls/server/tls.crt','tls/ca.crt','config/openshell/gateways/openshell/mtls/tls.key','gateway.toml'}
    if not required.issubset(c['files']) or set(c['tools'])!=set(BINARIES):
        raise Refusal('Missing launch-signing, TLS or tool binding')
    for name,sha in c['files'].items():
        if Path(name).is_absolute() or '..' in Path(name).parts:raise Refusal('Invalid bootstrap file binding')
        p=path_check(h/name,True)
        if not p.is_file() or digest(p)!=sha:raise Refusal('Bootstrap file changed or missing; do not auto-repair existing state')
    for row in c['tools'].values():
        p=path_check(row['path'])
        if digest(p)!=row['sha256']:raise Refusal('OpenShell executable changed')
    if (h/'gateway.toml').read_text()!=config_text(h,c['image']):raise Refusal('Unsafe gateway configuration')
    crypto=path_check(c['crypto']['path'])
    if digest(crypto)!=c['crypto']['sha256']:raise Refusal('OpenSSL executable changed')
    for cert in ['tls/ca.crt','tls/server/tls.crt','tls/client/tls.crt']:
        p=subprocess.run([str(crypto),'x509','-checkend','60','-noout','-in',str(h/cert)],env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=15)
        if p.returncode:raise Refusal('Certificate expired, expiring or invalid; do not silently renew')
    verify_certificates(crypto,h)
    return {'strict_tls_certificates':'PASS','status':'PREPARED','backend_version':'0.1.11','launch_signing_present':True,'tls_present':True,'runtime_started':False,'live_readiness':'UNVERIFIED'}


def start(home):
    check(home);h=Path(home);c=json.loads((h/'bootstrap.json').read_text())
    # Foreground service; Ctrl-C stops this dedicated gateway. No model listener.
    from repositories import env
    e=env({'runtime_home':str(h)})
    b=Path(c['tools']['openshell']['path']).parent;t=Path(c['tools_dir'])
    for p in [t/'bin',t/'sbin']:path_check(p)
    e['PATH']=str(b)+':'+str(t/'sbin')+':'+str(t/'bin')+':/usr/bin:/bin:/usr/sbin:/sbin'
    binary=c['tools']['openshell-gateway']['path']
    args=[binary,'--config',str(h/'gateway.toml'),'--bind-address','127.0.0.1','--port',str(c['port']),
          '--tls-cert',str(h/'tls/server/tls.crt'),'--tls-key',str(h/'tls/server/tls.key'),'--tls-client-ca',str(h/'tls/ca.crt'),
          '--enable-mtls-auth','true','--enable-operator-auth','true','--enable-gateway-service-routing','false','--enable-loopback-service-http','false']
    os.execve(binary,args,e)
