"""Real Git object/checkout tests on disposable local repositories; no network."""
import base64,hashlib,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'worker/vendor/git-client.zip')]
import repository_worker as w
from dulwich.repo import Repo
from dulwich.client import LocalGitClient

class WorkerGitTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.source=self.root/'source';self.source.mkdir()
        self.repo=Repo.init(str(self.source),default_branch=b'main');self.addCleanup(self.repo.close);self.repo.hooks={}
        self.head=self.commit('first')
        data=(ROOT/'worker/vendor/git-client.zip').read_bytes()
        self.payload={'repository':'example/alpha','sibling':'example/beta','token':'secret-sentinel',
                      'expected_head':self.head,'client':base64.b64encode(data).decode(),'client_sha256':hashlib.sha256(data).hexdigest()}
        source=str(self.source)
        class Transport:
            def clone(self,path,target,**kwargs):return LocalGitClient().clone(source,target,**kwargs)
            def fetch(self,path,target,**kwargs):return LocalGitClient().fetch(source,target,**kwargs)
        def urlopen(req,timeout):
            if '/example/beta' in req.full_url or req.full_url.endswith('/git-receive-pack'):
                raise w.urllib.error.HTTPError(req.full_url,403,'denied',{},None)
            class Response:
                status=200
                def __enter__(self):return self
                def __exit__(self,*a):pass
            return Response()
        self.patches=[patch('dulwich.client.Urllib3HttpGitClient',return_value=Transport()),patch('dulwich.client.default_urllib3_manager'),patch.object(w.urllib.request,'urlopen',side_effect=urlopen)]
        for p in self.patches:p.start();self.addCleanup(p.stop)
        self.target=self.root/'checkout'
    def commit(self,text):
        (self.source/'README.md').write_text(text);self.repo.get_worktree().stage(['README.md'])
        return self.repo.get_worktree().commit(no_verify=True,message=b'fixture',author=b'Test <test@example.invalid>',committer=b'Test <test@example.invalid>').decode()
    def clone(self):
        result=w.run(self.payload,self.target)
        # Local transport records a local URL; production HTTPS transport records HTTPS.
        with Repo(str(self.target)) as r:
            c=r.get_config();c.set((b'remote',b'origin'),b'url',b'https://github.com/example/alpha.git');c.write_to_path()
        return result
    def test_real_clone_and_refresh_preserve_dirty_worktree(self):
        self.assertEqual(self.clone()['action'],'cloned')
        (self.target/'README.md').write_text('user work')
        second=self.commit('upstream second');self.payload['expected_head']=second
        result=w.run(self.payload,self.target)
        self.assertEqual(result['action'],'fetched');self.assertFalse(result['working_tree_updated'])
        self.assertEqual((self.target/'README.md').read_text(),'user work')
        with Repo(str(self.target)) as r:
            self.assertEqual(r.head().decode(),self.head)
            self.assertEqual(r.refs[b'refs/remotes/origin/main'].decode(),second)
    def test_wrong_origin_refused(self):
        self.clone()
        with Repo(str(self.target)) as r:
            c=r.get_config();c.set((b'remote',b'origin'),b'url',b'https://github.com/example/beta.git');c.write_to_path()
        with self.assertRaises(ValueError):w.run(self.payload,self.target)
    def test_symlink_checkout_refused(self):
        self.target.symlink_to(self.source,target_is_directory=True)
        with self.assertRaises(ValueError):w.run(self.payload,self.target)
    def test_remote_move_refuses_tracking_update(self):
        self.clone();self.commit('moved')
        with self.assertRaises(ValueError):w.run(self.payload,self.target)
        with Repo(str(self.target)) as r:self.assertEqual(r.refs[b'refs/remotes/origin/main'].decode(),self.head)
    def test_dependency_tamper_refused(self):
        self.payload['client_sha256']='0'*64
        with self.assertRaises(ValueError):w.run(self.payload,self.target)
