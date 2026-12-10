import copy,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import bootstrap as b
from remote import Refusal

class BootstrapTests(unittest.TestCase):
    def test_long_path_refused(self):
        with self.assertRaises(Refusal):b.short_home('/'+'a'*61)
    def test_utf8_byte_length_not_character_length(self):
        with self.assertRaises(Refusal):b.short_home('/'+'é'*31)
    def test_relative_path_refused(self):
        with self.assertRaises(Refusal):b.short_home('runtime')
    def test_config_no_mounts_and_immutable_image(self):
        text=b.config_text(Path('/private/pilot'),'image@sha256:'+'a'*64)
        self.assertIn('enable_bind_mounts = false',text)
        self.assertIn('allow_driver_config = false',text)
        self.assertIn('image@sha256:'+'a'*64,text)
    def test_config_escapes_quotes(self):
        text=b.config_text(Path('/private/a"b'),'image')
        self.assertIn('a\\"b',text)
    def test_existing_runtime_refused_before_process(self):
        with tempfile.TemporaryDirectory() as d, patch.object(b,'short_home',return_value=Path(d)):
            with self.assertRaises(Refusal):b.initialize(d,d,d,'invalid',19443,'/trusted/openssl')
    def test_symlink_path_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()/'link';p.symlink_to('/usr')
            with self.assertRaises(Refusal):b.path_check(p)
    def test_world_readable_private_file_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()/'secret';p.write_text('fixture');p.chmod(0o644)
            with self.assertRaises(Refusal):b.path_check(p,True)
    def test_start_explicit_mtls_loopback_no_ambient_keys(self):
        with tempfile.TemporaryDirectory() as d:
            h=Path(d).resolve();c={'tools':{'openshell':{'path':'/trusted/bin/openshell'},'openshell-gateway':{'path':'/trusted/bin/openshell-gateway'}},'tools_dir':'/trusted/tools','port':19453}
            (h/'bootstrap.json').write_text(json.dumps(c))
            with patch.object(b,'check'),patch.object(b,'path_check'),patch.object(b.os,'execve') as execute,patch.dict(os.environ,{'GH_TOKEN':'sentinel','ANTHROPIC_API_KEY':'sentinel'}):
                b.start(str(h))
            binary,args,env=execute.call_args.args
            self.assertIn('--enable-mtls-auth',args);self.assertIn('127.0.0.1',args)
            self.assertNotIn('GH_TOKEN',env);self.assertNotIn('ANTHROPIC_API_KEY',env)
            self.assertEqual(env['HOME'],str(h))
    def test_start_validation_failure_no_process(self):
        with patch.object(b,'check',side_effect=Refusal('missing signer')),patch.object(b.os,'execve') as execute:
            with self.assertRaises(Refusal):b.start('/private/pilot')
            execute.assert_not_called()

    def test_explicit_ca_key_usage_and_constraints(self):
        self.assertIn('basicConstraints = critical,CA:true,pathlen:0',b.CA_CONFIG)
        self.assertIn('keyUsage = critical,keyCertSign,cRLSign',b.CA_CONFIG)
        self.assertIn('subjectKeyIdentifier = hash',b.CA_CONFIG)
    def test_distinct_leaf_roles_and_not_ca(self):
        for kind,role in [('server','serverAuth'),('client','clientAuth')]:
            text=b.leaf_extensions(kind)
            self.assertIn('basicConstraints = critical,CA:false',text)
            self.assertIn('extendedKeyUsage = '+role,text)
            self.assertIn('authorityKeyIdentifier = keyid,issuer',text)
        self.assertNotIn('serverAuth',b.leaf_extensions('client'))
    def test_unknown_certificate_role_refused(self):
        with self.assertRaises(Refusal):b.leaf_extensions('other')
    def test_strict_verifier_checks_both_roles_and_hostname(self):
        with patch.object(b.subprocess,'run') as run:
            run.return_value.returncode=0;b.verify_certificates('/trusted/openssl',Path('/private/pilot'))
        args=[x.args[0] for x in run.call_args_list]
        self.assertTrue(all('-x509_strict' in x for x in args))
        self.assertIn('sslserver',args[0]);self.assertIn('-verify_hostname',args[0]);self.assertIn('sslclient',args[1])
    def test_strict_verifier_refuses_failure(self):
        with patch.object(b.subprocess,'run') as run:
            run.return_value.returncode=1
            with self.assertRaises(Refusal):b.verify_certificates('/trusted/openssl',Path('/private/pilot'))
