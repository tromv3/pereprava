"""Exercise the actual Certbot CLI, HTTP-01 responder and renewal against a local ACME fixture."""
import base64
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import build_opener, ProxyHandler

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app/ppassets"))
import panel

IP = "1.1.1.1"  # identifier only, all HTTP requests go to loopback
now = dt.datetime.now(dt.timezone.utc)
issuer = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PP1 ephemeral test CA")])
ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(issuer.public_key())
      .serial_number(1).not_valid_before(now-dt.timedelta(days=10)).not_valid_after(now+dt.timedelta(days=10))
      .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
      .sign(issuer, hashes.SHA256()))


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, body, status=200, location=None):
        pem = isinstance(body,bytes)
        if not pem:
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Replay-Nonce",secrets.token_urlsafe(24))
        if self.path == "/challenge":
            self.send_header("Link", '<'+base+'/auth>;rel="up"')
        self.send_header("Content-Type","application/pem-certificate-chain" if pem else "application/json")
        if location:
            self.send_header("Location",base+location)
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self.send({"newNonce":base+"/nonce","newAccount":base+"/account",
                   "newOrder":base+"/new","revokeCert":base+"/revoke",
                   "meta":{"profiles":{"shortlived":"IP test"}}})

    def do_HEAD(self):
        self.send({},204)

    def do_POST(self):
        s = self.server
        body = decode(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["payload"])
        payload = json.loads(body or b"{}")
        identifier = {"type":"ip","value":IP}
        challenge = {"type":"http-01","url":base+"/challenge","token":s.token,
                     "status":"valid" if s.verified else "pending"}
        order = {"status":"pending","identifiers":[identifier],"authorizations":[base+"/auth"],
                 "finalize":base+"/finalize","profile":"shortlived"}
        if self.path == "/account":
            return self.send({"status":"valid","orders":base+"/orders"},201,"/account/1")
        if self.path == "/new":
            assert payload["identifiers"] == [identifier] and payload["profile"] == "shortlived", payload
            s.verified = False
            s.token = secrets.token_urlsafe(24)
            return self.send(order,201,"/order")
        if self.path == "/auth":
            return self.send({"identifier":identifier,"status":challenge["status"],"challenges":[challenge]})
        if self.path == "/challenge":
            url = f"http://127.0.0.1:{port}/.well-known/acme-challenge/{s.token}"
            with build_opener(ProxyHandler({})).open(url, timeout=4) as response:
                assert response.read().startswith((s.token+".").encode())
            s.verified = True
            return self.send(dict(challenge,status="valid"))
        if self.path == "/finalize":
            assert s.verified
            csr = x509.load_der_x509_csr(decode(payload["csr"]))
            san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            assert str(san.get_values_for_type(x509.IPAddress)[0]) == IP
            s.count += 1
            cert = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(name)
                    .public_key(csr.public_key()).serial_number(s.count+1)
                    .not_valid_before(now-dt.timedelta(days=5)).not_valid_after(now+dt.timedelta(hours=18))
                    .add_extension(san,critical=False).sign(issuer,hashes.SHA256()))
            s.chain = cert.public_bytes(serialization.Encoding.PEM)+ca.public_bytes(serialization.Encoding.PEM)
        if self.path in ["/order","/finalize"]:
            return self.send(dict(order,status="valid",certificate=base+"/cert"),200,"/order")
        if self.path == "/cert":
            return self.send(s.chain)
        self.send({},404)


if __name__=="__main__":
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1",0), Fixture) as server:
        server.token=secrets.token_urlsafe(24)
        server.count=0
        server.verified=False
        base="http://127.0.0.1:"+str(server.server_port)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        cfg={"domain":IP,"certbot":sys.argv[1]}
        for renew in [False,True]:
            cmd=panel.certbot_args(cfg,renew)+["--non-interactive","--server",base+"/directory",
                "--http-01-address","127.0.0.1","--http-01-port",str(port),
                "--config-dir",tmp+"/config","--work-dir",tmp+"/work","--logs-dir",tmp+"/logs"]
            subprocess.run(cmd,check=True,timeout=60,env=dict(os.environ,NO_PROXY="127.0.0.1"))
            assert server.count==1+int(renew), "Certbot did not renew a due certificate"
            assert (Path(tmp)/"config/live/pp/fullchain.pem").read_bytes()==server.chain
        server.shutdown()
        print("PASS: real Certbot, IP SAN, shortlived profile, HTTP-01 and renewal on loopback")
