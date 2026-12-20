"""Loopback regression for an accepted submission with a lost response."""
from contextlib import contextmanager
from http.client import HTTPConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import tempfile
from threading import Thread
from types import SimpleNamespace
import unittest

from hybrid import Failure, meter_server, submissions


@contextmanager
def serve(server):
    with server:
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=2)


class MeterTest(unittest.TestCase):
    def test_submission_disconnect_stays_unresolved(self):
        accepted = []

        class Wallet(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                accepted.append(request["method"])
                if len(accepted) == 4:
                    # Close after consuming the whole request, before any reply.
                    return
                challenged = len(accepted) == 2
                body = b"" if challenged else b'{"result":{}}'
                self.send_response(401 if challenged else 200)
                if challenged:
                    self.send_header("WWW-Authenticate", 'Digest realm="test", nonce="n"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with tempfile.TemporaryDirectory() as directory:
            client = SimpleNamespace(home=Path(directory))
            with serve(HTTPServer(("127.0.0.1", 0), Wallet)) as upstream, \
                    serve(meter_server(0, upstream, client.home)) as port:
                def call(method="submit_multisig"):
                    connection = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        connection.request("POST", "/json_rpc", json.dumps({"method": method}))
                        response = connection.getresponse()
                        response.read()
                        return response.status
                    finally:
                        connection.close()

                self.assertEqual(call("get_version"), 200)
                self.assertEqual(call(), 401)
                self.assertEqual(submissions(client), 0)
                self.assertEqual(call(), 200)
                self.assertEqual(submissions(client), 1)
                with self.assertRaises(RemoteDisconnected):
                    call()
                self.assertEqual(accepted, ["get_version"] + ["submit_multisig"] * 3)
                with self.assertRaisesRegex(Failure, "unresolved submission"):
                    submissions(client)


if __name__ == "__main__":
    unittest.main(verbosity=2)
