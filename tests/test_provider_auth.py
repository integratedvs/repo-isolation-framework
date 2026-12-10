import base64, copy, json, os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from provider_auth import ProviderAuth,validate_auth
from remote import Refusal
import gateway

class FederationTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name).resolve(); self.file=self.root/'identity.jwt'; self.now=1000
  self.p={'protocol':'messages','origin':'https://api.anthropic.com','models':['test-model'],'max_output_tokens':32,'auth':{'type':'anthropic-wif','identity_token_file':str(self.file),'issuer':'https://issuer.example','subject':'repo-a-gateway','audience':'claude-pilot','organization_id':'00000000-0000-0000-0000-000000000001','workspace_id':'wrkspc_test','service_account_id':'svac_test','federation_rule_id':'fdrl_test'}}
  self.claims={'iss':'https://issuer.example','sub':'repo-a-gateway','aud':'claude-pilot','exp':1500}; self.write()
  self.calls=[]; self.result={'access_token':'sk-ant-oat01-fixture','expires_in':120,'token_type':'Bearer','scope':'workspace:inference'}
 def tearDown(self): self.tmp.cleanup()
 def write(self,alg='RS256'):
  enc=lambda v:base64.urlsafe_b64encode(json.dumps(v).encode()).decode().rstrip('=')
  self.file.write_text(enc({'alg':alg})+'.'+enc(self.claims)+'.fixture');self.file.chmod(0o600)
 def exchange(self,body): self.calls.append(body);return self.result.copy()
 def adapter(self):return ProviderAuth(self.p,self.exchange,lambda:self.now)
 def test_exchange_binding_cache_rotation(self):
  a=self.adapter();self.assertIn('Authorization',a.headers());a.headers();self.assertEqual(len(self.calls),1)
  self.assertEqual(self.calls[0]['workspace_id'],'wrkspc_test');self.assertNotIn('scope',self.calls[0])
  self.now=1091;self.claims['exp']=1600;self.write();a.headers();self.assertEqual(len(self.calls),2)
 def test_wrong_identity_and_expiry_before_exchange(self):
  for k,v in [('iss','other'),('sub','repo-b'),('aud','other'),('exp',999),('exp',99999),('nbf',1100)]:
   old=self.claims.copy();self.claims[k]=v;self.write()
   with self.assertRaises(Refusal):self.adapter().headers()
   self.claims=old
  self.assertEqual(self.calls,[])
 def test_unsigned_and_unsafe_file(self):
  self.write('none')
  with self.assertRaises(Refusal):self.adapter().headers()
  self.write();self.file.chmod(0o644)
  with self.assertRaises(Refusal):self.adapter().headers()
 def test_scope_lifetime_and_header_injection(self):
  for k,v in [('scope','org:admin'),('scope','workspace:developer'),('expires_in',601),('expires_in',True),('access_token','x\r\ny'),('token_type','Other')]:
   old=self.result.copy();self.result[k]=v
   with self.assertRaises(Refusal):self.adapter().headers()
   self.result=old
 def test_refresh_failure_no_cached_fallback(self):
  a=self.adapter();a.headers();self.now=1091;self.result['scope']='org:admin'
  with self.assertRaises(Refusal):a.headers()
  self.assertIsNone(a.cached)
 def test_origin_and_mixed_auth(self):
  for change in [{'origin':'https://attacker.example'},{'key_file':'fallback'},{'auth_header':'bearer'}]:
   p=copy.deepcopy(self.p);p.update(change)
   with self.assertRaises(Refusal):validate_auth(p)
 def test_gateway_binding_denial_and_delivery(self):
  config={'schema':1,'listen':'127.0.0.1','port':8443,'certificate':'unused','tls_key':'unused','sessions_dir':str(self.root),'providers':{'repo-a':self.p}}
  gateway.issue_session(config,'example/a','repo-a',60,2,self.root/'session.json')
  delivery=json.loads((self.root/'session.json').read_text());self.assertNotIn('auth',delivery)
  broker=gateway.Broker(config,transport=lambda *_:self.fail('must not forward'))
  with self.assertRaises(Refusal):broker.request(delivery['gateway_token'],'/repo-b/v1/messages',{})
  config['providers']['repo-a']['auth']['workspace_id']='wrkspc_other'
  with self.assertRaises(Refusal):broker.request(delivery['gateway_token'],'/repo-a/v1/messages',{})
if __name__=='__main__':unittest.main()
