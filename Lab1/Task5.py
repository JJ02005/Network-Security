import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

token = ""


# handler for the local Tor hidden service
class TorHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        status = 200 if self.path == '/' else 404
        self.send_response(status)
        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        self.end_headers()

    def do_POST(self):
        global token
        if self.path == '/claim':
            length = int(self.headers.get('Content-Length', 0))
            token = self.rfile.read(length).decode()
            self.send_response(200)
        else:
            self.send_response(404)

        self.send_header('Content-Length', '0')
        self.send_header('Connection', 'close')
        self.end_headers()


# handler for the VPN interface
class VPNHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path == '/claim':
            body = token.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.send_header('Connection', 'close')
            self.end_headers()


def run_tor():
    server = ThreadingHTTPServer(('127.0.0.1', 8080), TorHandler)
    server.serve_forever()


def run_vpn():
    server = ThreadingHTTPServer(('0.0.0.0', 8090), VPNHandler)
    server.serve_forever()


if __name__ == '__main__':
    threading.Thread(target=run_tor, daemon=True).start()
    run_vpn()