"""Explicit local TLS acceptance. No GitHub, provider, VM, or model calls.

Not part of the network-blocked unit suite: this starts temporary loopback TLS
servers and runs an operator-selected OpenSSL. Generated keys are removed.
"""
import argparse
import hashlib
import http.server
import json
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import urllib.request
import uuid

ROOT=pathlib.Path(__file__).resolve().parents[1]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=b'STRICT_TLS_OK\n'
        self.send_response(200);self.send_header('Content-Length',str(len(body)))
        self.send_header('Connection','close');self.end_headers();self.wfile.write(body)
    def log_message(self,*args):pass


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('openssl','bin-dir','tools-dir','image','report'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--baseline-ca');parser.add_argument('--baseline-server')
    args=parser.parse_args()
    if bool(args.baseline_ca)!=bool(args.baseline_server):parser.error('Supply both baseline public certificate paths')
    report=pathlib.Path(args.report)
    if report.exists() or report.is_symlink():parser.error('Use a new report path')
    home=pathlib.Path.home()/('.tls-check-'+uuid.uuid4().hex[:8]);servers=[]
    result={'schema':1,'version':'0.3.0-preview.4','checks':{},'python':sys.version.split()[0],
            'python_ssl':ssl.OPENSSL_VERSION,'model_api_calls':0,'external_network_calls':0,'gateway_started':False}
    checks=result['checks']
    def openssl(extra):
        return subprocess.run([args.openssl,*extra],capture_output=True,timeout=15,
                              env={'PATH':'/usr/bin:/bin'})
    def client(role='client',trust=True):
        c=ssl.create_default_context(cafile=str(home/'tls/ca.crt') if trust else None)
        c.verify_flags |= ssl.VERIFY_X509_STRICT
        assert c.verify_mode==ssl.CERT_REQUIRED and c.check_hostname
        if role:c.load_cert_chain(str(home/'tls'/role/'tls.crt'),str(home/'tls'/role/'tls.key'))
        return c
    def server(role='server'):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(home/'tls'/role/'tls.crt'),str(home/'tls'/role/'tls.key'))
        ctx.load_verify_locations(cafile=str(home/'tls/ca.crt'));ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        s=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        s.socket=ctx.wrap_socket(s.socket,server_side=True)
        t=threading.Thread(target=s.serve_forever,daemon=True);t.start();servers.append((s,t))
        return s.server_address[1]
    def get(port,ctx):
        op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
        with op.open('https://localhost:'+str(port)+'/',timeout=5) as r:
            assert r.status==200 and r.read()==b'STRICT_TLS_OK\n'
    def denied(name,fn):
        try:fn()
        except (ssl.SSLError,urllib.error.URLError,ConnectionError) as e:
            reason=e.reason if isinstance(e,urllib.error.URLError) else e
            # Require an actual TLS/certificate failure, not a connectivity accident.
            assert isinstance(reason,ssl.SSLError),(name,type(reason).__name__)
            checks[name]={'status':'PASS','error_class':type(reason).__name__,'reason':str(reason.reason)}
        else:raise AssertionError(name+' unexpectedly accepted')
    try:
        result['openssl_version']=openssl(['version']).stdout.decode().strip()
        if args.baseline_ca:
            p=openssl(['verify','-x509_strict','-CAfile',args.baseline_ca,'-purpose','sslserver','-verify_hostname','localhost',args.baseline_server])
            error=(p.stdout+p.stderr).decode(errors='replace')
            assert p.returncode!=0 and 'key usage' in error.lower()
            checks['preview3_missing_ca_key_usage_reproduced']='PASS'
        command=['node',str(ROOT/'bin/repo-isolation.cjs'),'runtime-init','--home',str(home),
                 '--bin-dir',args.bin_dir,'--tools-dir',args.tools_dir,'--openssl',args.openssl,
                 '--image',args.image,'--port','19473']
        p=subprocess.run(command,capture_output=True,text=True,timeout=90)
        assert p.returncode==0,'Packaged runtime-init failed'
        checks['packaged_init_and_strict_preflight']='PASS'
        for role,purpose in [('server','sslserver'),('client','sslclient')]:
            p=openssl(['verify','-x509_strict','-CAfile',str(home/'tls/ca.crt'),'-purpose',purpose,str(home/'tls'/role/'tls.crt')])
            assert p.returncode==0;checks['openssl_strict_'+role+'_chain']='PASS'
        p=openssl(['verify','-x509_strict','-CAfile',str(home/'tls/ca.crt'),'-purpose','sslclient',str(home/'tls/server/tls.crt')])
        assert p.returncode!=0;checks['openssl_wrong_role_refused']='PASS'
        port=server();get(port,client());checks['python_strict_mutual_tls']='PASS'
        p=openssl(['s_client','-connect','127.0.0.1:'+str(port),'-servername','localhost',
                   '-verify_return_error','-verify_hostname','localhost','-x509_strict',
                   '-CAfile',str(home/'tls/ca.crt'),'-cert',str(home/'tls/client/tls.crt'),
                   '-key',str(home/'tls/client/tls.key'),'-brief','-no_ign_eof'])
        # A chain-verified handshake is checked independently from Python's HTTP request.
        text=(p.stdout+p.stderr).decode(errors='replace')
        assert p.returncode==0 and 'Verification: OK' in text
        checks['openssl_strict_mutual_tls_handshake']='PASS'
        def wrong_host():
            with socket.create_connection(('127.0.0.1',port),timeout=5) as raw:
                with client().wrap_socket(raw,server_hostname='wrong.example.invalid'):pass
        denied('wrong_hostname_refused',wrong_host)
        denied('untrusted_ca_refused',lambda:get(port,client(trust=False)))
        denied('missing_client_certificate_refused',lambda:get(port,client(role=None)))
        denied('server_certificate_as_client_refused',lambda:get(port,client(role='server')))
        wrong_port=server(role='client')
        denied('client_certificate_as_server_refused',lambda:get(wrong_port,client()))
        result['strict_flags_enabled']=True;result['verification_disabled']=False;result['result']='PASS'
        result['bootstrap_source_sha256']=hashlib.sha256((ROOT/'src/bootstrap.py').read_bytes()).hexdigest()
    finally:
        for s,t in servers:s.shutdown();s.server_close();t.join(5)
        if home.exists():shutil.rmtree(home)
        result['temporary_keys_and_runtime_removed']=not home.exists()
        result['local_test_servers_stopped']=all(not t.is_alive() for _,t in servers)
        if 'result' not in result:result['result']='FAIL'
        report.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'result':result['result'],'checks':len(checks),'report':str(report)}))

if __name__=='__main__':main()
