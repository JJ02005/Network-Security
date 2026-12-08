import hashlib
import asyncio
from hypercorn.config import Config
from hypercorn.asyncio import serve


async def app(scope, receive, send):
    if scope['type'] != 'http':
        return

    path = scope['path']
    method = scope['method']
    version = scope['http_version']

    # advertise HTTP/3 support when accessed over TCP
    if method == 'GET' and path == '/':
        headers = []
        if version in ['1.0', '1.1', '2']:
            headers.append((b'alt-svc', b'h3=":4433"'))
        await send({'type': 'http.response.start', 'status': 200, 'headers': headers})
        await send({'type': 'http.response.body', 'body': b''})

    elif method == 'GET' and path == '/proto':
        if version == '3':
            proto = b'HTTP/3'
        elif version == '2':
            proto = b'HTTP/2'
        else:
            proto = b'HTTP/1.1'

        await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'content-type', b'text/plain')]})
        await send({'type': 'http.response.body', 'body': proto})

    # read incoming body chunks asynchronously to support parallel QUIC streams
    elif method == 'POST' and path == '/hash':
        body = b''
        more = True
        while more:
            msg = await receive()
            body += msg.get('body', b'')
            more = msg.get('more_body', False)

        digest = hashlib.sha256(body).hexdigest().encode()
        await send({'type': 'http.response.start', 'status': 200, 'headers': [(b'content-type', b'text/plain')]})
        await send({'type': 'http.response.body', 'body': digest})

    else:
        await send({'type': 'http.response.start', 'status': 404, 'headers': []})
        await send({'type': 'http.response.body', 'body': b''})


cfg = Config()
cfg.bind = ["0.0.0.0:4433"]
cfg.quic_bind = ["0.0.0.0:4433"]
cfg.certfile = "cert.pem"
cfg.keyfile = "chiave.pem"

if __name__ == '__main__':
    asyncio.run(serve(app, cfg))