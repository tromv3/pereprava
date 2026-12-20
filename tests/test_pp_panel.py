"""Run with PP_SUB pointing to the built Go pp-sub binary."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
import shutil
import socket
import subprocess
import time
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('panel', Path(__file__).resolve().parents[1] / 'app/ppassets/panel.py')
pp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pp)


class Panel(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for directory in ['private', 'public', 'units']:
            (root / directory).mkdir()
        settings = patch.multiple(pp, ROOT=root, CONFIG=root/'private/config.json', UNITS=root/'units', ACME=root/'private/acme')
        settings.start()
        self.addCleanup(settings.stop)
        self.cfg = dict(base='https://profiles.example.org:8443', host='192.0.2.1', port=8443, domain='profiles.example.org',firewall=False)
        self.link = 'vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=old.example&pbk=' + 'a'*43
        self.row = dict(name='alice', link=self.link)
        original = pp.run

        def local(*args, **kwargs):
            if args[0] != root/'pp-sub':
                raise AssertionError('unexpected command')
            return original(os.environ['PP_SUB'], *args[1:], **kwargs)

        shim = patch.object(pp,'run',local)
        shim.start()
        self.addCleanup(shim.stop)

    def publish(self, action):
        return pp.publish(self.cfg,'alice',action,json.dumps([self.row]).encode())

    @unittest.skipUnless(os.getenv('PP_SUB'),'build pp-sub first')
    def test_lifecycle(self):
        source = self.publish('issue')
        path = pp.state_path('alice')
        original = pp.load(path)
        obj = pp.public_path(original)
        self.assertNotIn(b'vless',obj.read_bytes())
        with self.assertRaises(pp.Failure):
            self.publish('issue')
        self.row['link']=self.link.replace('old.example','new.example')
        self.assertEqual(source,self.publish('sync'))
        self.assertGreater(pp.load(path)['Revision'],original['Revision'])
        self.row['disabled']='manual'
        with self.assertRaises(pp.Failure):
            self.publish('sync')
        self.assertFalse(obj.exists())
        self.row['disabled']=None
        self.assertEqual(source,self.publish('sync'))
        self.row['link']=self.link.replace('0001@','0002@')
        with self.assertRaises(pp.Failure):
            self.publish('sync')
        self.assertFalse(obj.exists())
        self.assertNotEqual(source,self.publish('reissue'))
        self.assertFalse(obj.exists())
        pp.revoke(path)
        self.assertFalse(path.exists())
        self.assertEqual([], list((pp.ROOT/'public').iterdir()))

    @unittest.skipUnless(os.getenv('PP_SUB'),'build pp-sub first')
    def test_exit_and_redaction(self):
        data=json.dumps(dict(link=self.link)).encode()
        source=pp.publish(self.cfg,'@exit','issue',data)
        with patch.object(pp,'report',return_value=data), patch.object(pp,'verify',return_value="date"), patch.object(pp,'run') as run:
            run.return_value.returncode=0
            pp.sync(self.cfg)
            info=pp.status(self.cfg)
            self.assertTrue(info["users"]["@exit"])
            self.assertNotIn(source,json.dumps(info))
            self.assertNotIn('pp1=',json.dumps(info))

    def test_sync_results(self):
        check = pp.ROOT / 'private/sync.json'
        pp.sync(self.cfg)
        self.assertIsNone(pp.load(check)['lastSuccess'])
        for name in ['alice', 'bob']:
            pp.write(pp.state_path(name), json.dumps({'Account':name}).encode())
        with patch.object(pp, 'report'), patch.object(pp, 'publish') as publish, \
                patch.object(pp.time, 'time', side_effect=[100, 200, 300]):
            pp.sync(self.cfg)
            self.assertEqual(pp.load(check)['lastSuccess'], 100)
            publish.side_effect = [None, pp.Failure('offline')]
            pp.sync(self.cfg)
            result = pp.load(check)
            self.assertEqual((result['lastSuccess'], result['checked'], result['total'], len(result['failed'])),
                             (100, 200, 2, 1))
            publish.side_effect = None
            pp.sync(self.cfg)
            self.assertEqual(pp.load(check)['lastSuccess'], 300)

    def test_units(self):
        pp.make_units(8443)
        text=(pp.UNITS/'pereprava-pp.service').read_text()
        self.assertIn('DynamicUser=yes',text)
        self.assertIn('LoadCredential=key:',text)
        self.assertIn('public 8443',text)
        self.assertIn('60s',(pp.UNITS/'pereprava-pp-sync.timer').read_text())
        self.assertIn('12h',(pp.UNITS/'pereprava-pp-renew.timer').read_text())

    @unittest.skipUnless(os.getenv('PP_SUB') and shutil.which("openssl"), "requires openssl and pp-sub")
    def test_https_service(self):
        private=pp.ROOT/'private'
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=profiles.example.org","-addext","subjectAltName=DNS:profiles.example.org,IP:127.0.0.1",
                        "-keyout",str(private/'key'),"-out",str(private/'chain')],check=True,capture_output=True)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            self.cfg["port"]=sock.getsockname()[1]
        self.publish("issue")
        filename=pp.public_path(pp.load(pp.state_path("alice")))
        env=dict(os.environ,CREDENTIALS_DIRECTORY=str(private))
        with subprocess.Popen([os.environ['PP_SUB'],"serve",str(pp.ROOT/'public'),str(self.cfg['port'])],env=env) as proc:
            try:
                context=pp.ssl.create_default_context(cafile=str(private/'chain'))
                for _ in range(50):
                    try:
                        with patch.object(pp.ssl,"create_default_context",return_value=context):
                            self.assertTrue(pp.verify(self.cfg))
                            self.assertTrue(pp.verify(dict(self.cfg,domain="127.0.0.1")))
                            with self.assertRaises(pp.ssl.SSLCertVerificationError):
                                pp.verify(dict(self.cfg,domain="127.0.0.2"))
                        break
                    except ConnectionRefusedError:
                        time.sleep(.1)
                import http.client
                conn=http.client.HTTPSConnection("profiles.example.org",self.cfg["port"],context=context,timeout=4)
                conn._create_connection=lambda addr,*args:socket.create_connection(("127.0.0.1",addr[1]),4)
                conn.request("GET","/"+filename.name)
                result=conn.getresponse()
                self.assertEqual(result.status,200)
                self.assertEqual(result.read(),filename.read_bytes())
                conn.request("GET","/private/key")
                self.assertEqual(conn.getresponse().status,404)
                conn.close()
            finally:
                proc.terminate()

    def test_install_and_cleanup(self):
        staging=pp.ROOT/"staging"
        staging.mkdir()
        for name in ("panel.py","exitctl","pp-sub"):
            (staging/name).write_bytes(b"fixture")
        with patch.object(pp,"preflight"),patch.object(pp,"certificate"),patch.object(pp,"verify",return_value="date"),patch.object(pp,"run") as cmd:
            pp.install("profiles.example.org",8443,"192.0.2.1",False,staging)
            self.assertTrue(pp.CONFIG.exists())
            self.assertTrue((pp.ROOT/"pp-sub").exists())
            pp.uninstall(pp.load(pp.CONFIG))
            self.assertFalse(pp.CONFIG.exists())
            self.assertFalse(list(pp.UNITS.glob("*")))
            cmd.assert_any_call("systemctl","disable","--now",*pp.SERVICES)

    def test_failed_install_keeps_no_units(self):
        staging=pp.ROOT/"staging"
        staging.mkdir()
        for name in ("panel.py","exitctl","pp-sub"):
            (staging/name).write_bytes(b"fixture")
        with patch.object(pp,"preflight"),patch.object(pp,"certificate"),patch.object(pp,"verify",side_effect=OSError),patch.object(pp.time,"sleep"),patch.object(pp,"run"):
            with self.assertRaises(pp.Failure):
                pp.install("profiles.example.org",8443,"192.0.2.1",False,staging)
            self.assertFalse(pp.CONFIG.exists())
            self.assertFalse(list(pp.UNITS.glob("*")))

    def test_ufw_preserves_existing_rule(self):
        with patch.object(pp,"run") as cmd:
            cmd.return_value.stdout=b"ufw allow 80/tcp comment 'website'\n"
            self.assertFalse(pp.ufw(80,True))
            pp.ufw(80,False)
            for entry in cmd.call_args_list:
                self.assertEqual(entry.args,("ufw","show","added"))

    def test_temporary_port_cleanup(self):
        self.cfg["firewall"]=True
        with patch.object(pp,"ufw",return_value=True) as fw, patch.object(pp,"run",side_effect=pp.Failure("ACME")):
            with self.assertRaises(pp.Failure):
                pp.certificate(self.cfg)
            self.assertEqual([x.args for x in fw.call_args_list],[(80,True),(80,False)])

    def test_bad_inputs(self):
        for domain in ['x', 'bad;host.example', '-test.org', '127.0.0.1','10.0.0.1','192.0.2.1',
                       '100.64.1.1','0.0.0.0','224.0.0.1','::1','1.2.3.999','169.254.1.1']:
            with self.assertRaises(pp.Failure):
                pp.preflight(domain,8443)
        with self.assertRaises(pp.Failure):
            pp.public_path({'Source':'https://example.org/../../private/config.json'})

    def test_ip_no_dns(self):
        with patch.object(pp.Path,'is_dir',return_value=True), patch.object(pp,'run') as cmd, \
                patch.object(pp.socket,'socket'), patch.object(pp.socket,'getaddrinfo',side_effect=AssertionError):
            cmd.return_value.stdout=b'systemd 255'
            pp.preflight('1.1.1.1',8443)

    def test_ip_and_domain_args(self):
        self.assertIn('-d',pp.certbot_args(self.cfg,False))
        self.assertNotIn('shortlived',pp.certbot_args(self.cfg,True))
        self.cfg.update(domain='1.1.1.1',certbot='/opt/test/bin/certbot')
        for renew in [False, True]:
            args=pp.certbot_args(self.cfg,renew)
            self.assertEqual(args[0],self.cfg['certbot'])
            self.assertIn('shortlived',args)
            self.assertNotIn('-d',args)
            if not renew:
                self.assertEqual(args[args.index('--ip-address')+1],'1.1.1.1')
            else:
                self.assertIn('--no-random-sleep-on-renew',args)

    def test_certbot_versions(self):
        with patch.object(pp,'run') as cmd:
            for version,ok in [('2.9.0',False),('5.3.0',False),('5.4.0',True),('5.11.0',True)]:
                cmd.return_value=subprocess.CompletedProcess([],0,('certbot '+version).encode(),b'')
                self.assertEqual(pp.certbot_supports_ip('certbot'),ok)

    def test_isolated_certbot(self):
        with patch.object(pp.shutil,'which',return_value='/usr/bin/certbot'), \
                patch.object(pp,'certbot_supports_ip',side_effect=[False,True]), \
                patch.object(pp.sys,'version_info',(3,11)), patch.object(pp,'run') as cmd:
            self.assertTrue(pp.prepare_certbot(True).endswith('certbot'))
            self.assertTrue(any('venv' in call.args for call in cmd.call_args_list))
            self.assertTrue(any('certbot>=5.4,<6' in call.args for call in cmd.call_args_list))

    def test_reload_retry_and_warning(self):
        live=pp.ACME/'live/pp/fullchain.pem'
        live.parent.mkdir(parents=True)
        live.write_bytes(b'old')
        self.cfg['domain']='1.1.1.1'
        def renewed(*args,**kwargs):
            if args[0]=='systemctl':
                raise pp.Failure('reload failed')
            live.write_bytes(b'new')
            return subprocess.CompletedProcess(args,0)
        with patch.object(pp,'run',side_effect=renewed), self.assertRaises(pp.Failure):
            pp.renew_certificate(self.cfg)
        record=pp.ROOT/'private/renewal.json'
        self.assertFalse(pp.load(record)['ok'])
        with patch.object(pp,'run') as cmd:
            cmd.return_value.returncode=0
            pp.renew_certificate(self.cfg)
            cmd.assert_called_with('systemctl','restart',pp.WEB)
        self.assertTrue(pp.load(record)['ok'])

    def test_renewal(self):
        live=pp.ACME/'live/pp/fullchain.pem'
        live.parent.mkdir(parents=True)
        live.write_bytes(b'old')
        with patch.object(pp,'run') as cmd:
            cmd.return_value.returncode=0
            pp.certificate(self.cfg, True)
            self.assertEqual(1,cmd.call_count)
            def renewed(*args,**kwargs):
                live.write_bytes(b'new')
                return pp.subprocess.CompletedProcess(args,0)
            cmd.side_effect=renewed
            pp.certificate(self.cfg,True)
            cmd.assert_called_with('systemctl','restart',pp.WEB)


if __name__ == '__main__':
    unittest.main()
