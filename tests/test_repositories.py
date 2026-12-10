import copy,contextlib,json,tempfile,unittest
from pathlib import Path
import sys
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import repositories as r
from remote import Refusal
from test_adapter import P

class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.state=Path(self.tmp.name).resolve();self.state.chmod(0o700)
        self.c={'openshell':'/trusted/openshell','runtime_home':'/trusted/runtime','policy':copy.deepcopy(P),'sandbox':'repo-alpha','issuer':{'app_id':1,'key_path':'/private/key'}}
        for name,data in [('enrollment.json',self.c),('binding.json',{'sandbox_id':'bound-id'})]:
            f=self.state/name;f.write_text(json.dumps(data));f.chmod(0o600)
        self.events=[];test=self
        class Controller:
            def __init__(self,state):
                self.c={'repositories':{'example/alpha':{'id':101,'private':True}},'issuers':{'example':test.c['issuer']}}
            @contextlib.contextmanager
            def lock(self,timeout=None):yield
            def revoke_recorded(self,repo):test.events.append('revoke')
            def mint(self,repo):
                test.events.append('mint');return {'token':'secret-sentinel','repository':repo,'repository_id':101}
        self.controller=Controller
        self.patches=[patch.object(r,'validate',side_effect=lambda c:c),patch.object(r.ra,'Controller',Controller),patch.object(r,'verify_runtime'),patch.object(r.ra,'checked_api',side_effect=lambda path,t: {'repositories':[{'id':101}]} if path=='/installation/repositories' else {'object':{'sha':'a'*40}}),patch.object(r.ra,'api',side_effect=lambda path,t:(401,None) if path=='/installation/repositories' else (404,None)),patch.object(r,'command',return_value=json.dumps({'head':'a'*40,'action':'fetched','sibling_network_status':403,'sibling_git_status':403,'push_route_status':403,'credential_in_git_config':False}))]
        self.bootstrap_patch=patch('bootstrap.check',return_value={'status':'PREPARED'});self.bootstrap_patch.start();self.addCleanup(self.bootstrap_patch.stop)
        self.mocks=[p.start() for p in self.patches]
        for p in self.patches:self.addCleanup(p.stop)
    def test_refresh_revokes_before_and_after_fetch(self):
        out=r.refresh(self.state);self.assertEqual(self.events,['revoke','mint','revoke'])
        self.assertTrue(out['token_revoked']);self.assertFalse(out['working_tree_updated'])
        self.assertNotIn('secret-sentinel',(self.state/'last-fetch.json').read_text())
    def test_token_only_on_stdin(self):
        r.refresh(self.state);args=self.mocks[-1].call_args.args
        self.assertNotIn('secret-sentinel',str(args[1]));self.assertIn('secret-sentinel',args[2])
    def test_worker_failure_still_revokes(self):
        self.mocks[-1].side_effect=Refusal('failed')
        with self.assertRaises(Refusal):r.refresh(self.state)
        self.assertEqual(self.events,['revoke','mint','revoke'])
        self.assertFalse((self.state/'last-fetch.json').exists())
    def test_scope_mismatch_stops_before_worker(self):
        self.mocks[3].side_effect=None;self.mocks[3].return_value={'repositories':[{'id':102}]}
        with self.assertRaises(Refusal):r.refresh(self.state)
        self.mocks[-1].assert_not_called();self.assertEqual(self.events[-1],'revoke')
    def test_sibling_success_refused(self):
        self.mocks[4].side_effect=lambda path,t:(401,None) if path=='/installation/repositories' else (200,{})
        with self.assertRaises(Refusal):r.refresh(self.state)
        self.mocks[-1].assert_not_called()
    def test_drift_no_mint(self):
        self.mocks[2].side_effect=Refusal('policy drift')
        with self.assertRaises(Refusal):r.refresh(self.state)
        self.assertNotIn('mint',self.events)
    def test_unknown_creation_no_mint(self):
        (self.state/'binding.json').write_text('{"sandbox_id":null}')
        with self.assertRaises(Refusal):r.refresh(self.state)
        self.assertNotIn('mint',self.events)
    def test_stop_no_worker_or_new_token(self):
        self.assertEqual(r.refresh(self.state,stop=True)['status'],'revoked')
        self.assertEqual(self.events,['revoke']);self.mocks[2].assert_not_called()
    def test_unconfirmed_revocation_not_pass(self):
        self.mocks[4].side_effect=lambda path,t:(200,{}) if path=='/installation/repositories' else (404,None)
        with self.assertRaises(Refusal):r.refresh(self.state)
        self.assertFalse((self.state/'last-fetch.json').exists())
    def test_worker_output_not_receipt_authority(self):
        self.mocks[-1].return_value=json.dumps({'head':'b'*40,'token':'secret-sentinel'})
        with self.assertRaises(Refusal):r.refresh(self.state)
    def test_effective_policy_added_domain_denied(self):
        self.patches[2].stop()
        expected=r.adapter.compile_policy(P);bad=copy.deepcopy(expected)
        bad['network_policies']['extra']={'endpoints':[]}
        self.mocks[-1].side_effect=[json.dumps({'id':'bound-id','phase':'ready'}),json.dumps({'policy':bad})]
        with self.assertRaises(Refusal):r.verify_runtime(self.c,{'sandbox_id':'bound-id'})
    def test_sandbox_replacement_denied(self):
        self.patches[2].stop();self.mocks[-1].return_value=json.dumps({'id':'different','phase':'ready'})
        with self.assertRaises(Refusal):r.verify_runtime(self.c,{'sandbox_id':'bound-id'})

    def test_pending_revocation_failure_blocks_mint(self):
        with patch.object(self.controller,'revoke_recorded',side_effect=RuntimeError('unconfirmed')):
            with self.assertRaises(RuntimeError):r.refresh(self.state)
        self.assertNotIn('mint',self.events)
    def test_stop_works_when_runtime_binary_drifts(self):
        self.mocks[0].side_effect=Refusal('binary drift')
        self.assertEqual(r.refresh(self.state,stop=True)['status'],'revoked')
        self.mocks[0].assert_not_called()
    def test_existing_state_enrollment_refuses_before_runtime(self):
        with patch.object(r,'validate',return_value=self.c):
            with self.assertRaises(Refusal):r.enroll(self.state/'enrollment.json',self.state)
        self.mocks[-1].assert_not_called()
    def test_enrollment_creation_failure_retains_intent_no_retry(self):
        self.mocks[-1].side_effect=Refusal('uncertain')
        with patch.object(r.ra,'Controller', wraps=None) as C:
            C.return_value.c={}
            new=self.state/'new'
            with self.assertRaises(Refusal):r.enroll(self.state/'enrollment.json',new)
            self.assertEqual(json.loads((new/'binding.json').read_text())['status'],'creation-intent')
            self.assertEqual(self.mocks[-1].call_count,1)
            C.return_value.mint.assert_not_called()

    def test_bootstrap_failure_before_enrollment_state(self):
        with patch('bootstrap.check',side_effect=Refusal('missing launch signer')),patch.object(r.ra,'initialize') as init:
            with self.assertRaises(Refusal):r.enroll(self.state/'enrollment.json',self.state/'new')
            init.assert_not_called()
