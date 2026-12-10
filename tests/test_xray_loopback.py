"""Live Xray socket binding test using loopback only; no system proxy or TUN.

Run: python tests/test_xray_loopback.py /path/to/xray
"""
import http.client
import http.server
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data = self.client_address[0].encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def main():
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    # Explicitly verify loopback alias support rather than touching adapters.
    with socket.socket() as probe:
        probe.bind(("127.0.0.2", 0))
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as target:
        thread = threading.Thread(target=target.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as folder:
                with socket.socket() as reserve:
                    reserve.bind(("127.0.0.1", 0))
                    port = reserve.getsockname()[1]
                config = {"log": {"loglevel": "warning"},
                          "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": port, "protocol": "http"}],
                          "outbounds": [{"tag": "direct", "protocol": "freedom", "sendThrough": "127.0.0.2"}]}
                path = Path(folder) / "config.json"
                path.write_text(json.dumps(config), encoding="utf-8")
                with (Path(folder) / "xray.log").open("w+b") as log:
                    proc = subprocess.Popen([binary, "run", "-c", str(path)], stdout=log, stderr=log)
                    try:
                        deadline = time.monotonic() + 8
                        while time.monotonic() < deadline:
                            if proc.poll() is not None:
                                log.seek(0)
                                raise RuntimeError(log.read().decode(errors="replace"))
                            try:
                                with socket.create_connection(("127.0.0.1", port), timeout=.3):
                                    break
                            except OSError:
                                time.sleep(.1)
                        else:
                            raise RuntimeError("Xray did not start")
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        try:
                            conn.request("GET", f"http://127.0.0.1:{target.server_port}/")
                            response = conn.getresponse()
                            peer = response.read().decode("ascii")
                            assert response.status == 200 and peer == "127.0.0.2", (response.status, peer)
                        finally:
                            conn.close()
                        print("PASS: actual HTTP request entered 127.0.0.1; target observed source 127.0.0.2")
                    finally:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)
        finally:
            target.shutdown()
            thread.join(timeout=5)


if __name__ == "__main__":
    main()
