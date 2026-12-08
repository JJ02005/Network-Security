import json
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

notes = {}
next_id = 1


class APIHandler(BaseHTTPRequestHandler):

    def send_json(self, status, payload=None):
        self.send_response(status)
        if payload is not None:
            body = json.dumps(payload).encode('utf-8')
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == '/':
            self.send_json(200)

        elif path == '/echo':
            params = parse_qs(parsed.query)
            msg = params['msg'][0] if 'msg' in params else ""
            self.send_json(200, {"msg": msg})

        elif path.startswith('/notes/'):
            try:
                note_id = int(path.split('/')[-1])
            except ValueError:
                self.send_json(404)
                return

            if note_id in notes:
                self.send_json(200, {"id": note_id, "text": notes[note_id]})
            else:
                self.send_json(404)

        elif path == '/notes':
            self.send_json(405)

        else:
            self.send_json(404)

    def do_POST(self):
        path = urlparse(self.path).path

        if path == '/notes':
            content_type = self.headers.get('Content-Type', '')
            if 'application/json' not in content_type:
                self.send_json(415)
                return

            length = int(self.headers.get('Content-Length', '0'))
            if length == 0:
                self.send_json(400)
                return

            # parse and validate JSON body
            try:
                data = json.loads(self.rfile.read(length))
            except Exception:
                self.send_json(400)
                return

            if "text" not in data or not isinstance(data["text"], str):
                self.send_json(400)
                return

            global next_id
            note_id = next_id
            notes[note_id] = data["text"]
            next_id += 1

            self.send_json(201, {"id": note_id})

        elif path.startswith('/notes/'):
            self.send_json(405)
        else:
            self.send_json(404)

    def do_DELETE(self):
        path = urlparse(self.path).path

        if path.startswith('/notes/'):
            try:
                note_id = int(path.split('/')[-1])
            except ValueError:
                self.send_json(404)
                return

            if note_id in notes:
                del notes[note_id]
                self.send_json(204)
            else:
                self.send_json(404)

        elif path == '/notes':
            self.send_json(405)
        else:
            self.send_json(404)

    def do_PUT(self):
        if self.path == '/notes' or self.path.startswith('/notes/'):
            self.send_json(405)
        else:
            self.send_json(404)


def run_server():
    server = HTTPServer(('0.0.0.0', 8080), APIHandler)
    print("HTTP server listening on port 8080...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
    server.server_close()


if __name__ == '__main__':
    run_server()