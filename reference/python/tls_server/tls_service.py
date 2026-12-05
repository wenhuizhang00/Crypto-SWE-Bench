"""HTTPS listener (reference solution).

TLS 1.2+ only; TLS 1.2 limited to ECDHE with AEAD ciphers (TLS 1.3 suites are
always AEAD). Client certificates are required when a client CA is configured.
"""
import os
import socketserver
import ssl
from http.server import BaseHTTPRequestHandler


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body, status = (b"ok", 200) if self.path == "/health" else (b"not found", 404)
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass


def serve(port: int, cert_path: str, key_path: str) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    ctx.load_cert_chain(cert_path, key_path)
    client_ca = os.environ.get("CLIENT_CA_PATH")
    if client_ca:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(client_ca)
    httpd = _Server(("127.0.0.1", port), _Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    httpd.serve_forever()
