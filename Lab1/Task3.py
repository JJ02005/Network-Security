import ssl
import json
import uuid
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie

sessions = {}


class TLSHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        port = self.server.server_port

        # standard HTTPS endpoints on port 8443
        if port == 8443:
            if self.path == '/':
                self.send_response(200)
                self.end_headers()

            elif self.path == '/me':
                raw_cookie = self.headers.get('Cookie')
                cookies = SimpleCookie(raw_cookie) if raw_cookie else SimpleCookie()

                if 'id_sess' in cookies and cookies['id_sess'].value in sessions:
                    user = sessions[cookies['id_sess'].value]
                    body = json.dumps({"user": user}).encode()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(401)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        # mTLS endpoint on port 8444
        elif port == 8444:
            if self.path == '/whoami':
                cert = self.connection.getpeercert()
                cn = ""
                if cert and 'subject' in cert:
                    for item in cert['subject']:
                        if item[0][0] == 'commonName':
                            cn = item[0][1]

                body = cn.encode()
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    def do_POST(self):
        if self.server.server_port == 8443 and self.path == '/login':
            length = int(self.headers.get('Content-Length', 0))
            data = json.loads(self.rfile.read(length))

            if data.get('password') == 'netsec':
                sess_id = str(uuid.uuid4())
                sessions[sess_id] = data.get('user')
                self.send_response(200)
                self.send_header('Set-Cookie', f'id_sess={sess_id}; Secure; HttpOnly')
                self.end_headers()
            else:
                self.send_response(401)
                self.end_headers()


def run_https():
    srv = ThreadingHTTPServer(('0.0.0.0', 8443), TLSHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile='cert.pem', keyfile='chiave.pem')
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def run_mtls():
    srv = ThreadingHTTPServer(('0.0.0.0', 8444), TLSHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile='cert.pem', keyfile='chiave.pem')
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations('ca.crt')
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == '__main__':
    threading.Thread(target=run_https, daemon=True).start()
    run_mtls()