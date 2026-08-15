import ssl, os, json, base64, hashlib, struct, datetime
from http.server import HTTPServer, BaseHTTPRequestHandler
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from cryptography import x509

DLL_PATH  = r"C:\prestige.dll"
RPHP_PATH = r"C:\Users\May Tinh Chau A\Desktop\ProjectPresitge\r.php"
PORT = 443

# server private key (for TLS + decrypting client challenge)
KEY_B64 = 'MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQC93bdvXDcGUfDE33YJUaJlmbX54RnloqnrInBHbFYmxZCwABXmtKkuGsqIJur+bPhY6OxmktddPR75r4r86y+4cyfitxN/FsX4wAFahNBcaNOY3DMmd0s7r1iMgVy4I6FzJrLEc1PdVudjp3eXR3sLPLy2+7g6HP9CShAmx9GA91I74Utg1bQA7TmRN8eN+xMkA1uLgQZiE+qZ2j+9PB50j4Nt3Tlmhnf5/H5hb0xjfcJ1qccqrMics+NobD8EftUQom00zT5j4khuvJQXaFjwoSFJ1tv9LxVpoSjKflyyRbnYWipWh+IGllEiHOyIqrcaPQlGxRMaxehCZgp8LpubAgMBAAECggEAGMLooGJTXsSi9Nn7x91Yo413WR5NRVCAfoTgRcBQQAA2DW4FbTAUfEnMLhN9RC8r+FRwODRgV+2Xs5J8Ot3lPFXwVrXvmfx7VySbSJXXoqWdKutU1GhsbF1C3Bgm4nDrJlxephYwUsZ5qNp3U0hkOKP0LJ0JerK7a4bDMnuOzBW7HHQkozVBx4Wzo8X9BNjrjgarPFQH2STV6vKcnPhxFEQteEbpcs7e1ASD+gOXNhnPBeyF2JpEJFz8IagZo2g+zKawwOQ6VhxAIFUqwRfbwvwWKK2eEqLs8A61c6jI80mZE/bxsPT+qpzuOcZ3O3MCiJTzmEHiQrcCXFNB4SXY0QKBgQD86nMm+p/DUkJs+S3xlJoGm8phxyeWbKlN6wmdkV467xe9kBrtmStgJAJxvO0C7ugeKpUa5HeQz93M6F+OtiKlJ3Gz00VAoesC51cxYO0b/3MkLFQXSPpqfWQ5bQJwr3lM3BTK18DWzIacxwC/LlPjJn0Au7GDdfkSKVC7UqNmOQKBgQDALnBLxpHNrMu2LPDsBhShGIZVeu3QfSN5YDwk/ABzsHD7UScXyKx70a7uC7TmLHWejO3NVmiX5bj9Wenn0mwON8y7biQ+gPt83N7O+0r1sOCO9XES/a2Yxbr1OYjXyog+c/0UQjlSdufu3GwWxYe9eGxP6aaM1xyJUic+joUwcwKBgQDDEEfz/kSOLrmQtraaplQNWMbElwePWwtRTz/BSUb2CUW0LJq4OfRcWCmSc3YRVxWrfog1j5QwGkIlMevRc+RQoJVvbjjxWnCZcrerG+iEOYcilRXeR6jrzP4p1EuXgZ76ipt2vuS6RlBkRo/q495LSXoLwLdufuS0/yyG7Xuc8QKBgQCkTM9qqRfr68e5NtC+KDCozUvDdrYsIWAbm5+vytYkEft1kJrIZaK4tLpF/zIn+miQJVIE09PV0OsHhkBIFgiVWzUoJHDOEv1ucXH3KLWcORyye7mxD7nDO4CruAV630b9hbIfCMLy8n81IbMzAKsc3ABVjZ77F8joyZiNjdDmawKBgQCuIVau2pfswNif2xPujE3Fpa90J4MTjDJm/6ONZ4atf+ve45zFp1vjSQhbQ4ylbgixPOvbHrVHpDSN2xFDjx2Nc5WKtDKBsZT4fA8e5BrhJhGPi/XSb4i1FlmY2VYEj9CnmEDn/mrJawk8cs2PwOoIE+tZ8aDCNsKeisktZI0WkA=='

key_der = base64.b64decode(KEY_B64)
server_private_key = serialization.load_der_private_key(key_der, password=None, backend=default_backend())
print('[+] Server RSA key loaded')

# client public key — từ cert.pem, dùng để encrypt response về cho client
base_dir = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(base_dir, 'cert.pem'), 'rb') as f:
    cert = x509.load_pem_x509_certificate(f.read(), default_backend())
client_public_key = cert.public_key()
print('[+] Client public key loaded from cert.pem')

request_log = []

def decrypt_client_blob(blob_b64):
    try:
        blob = base64.b64decode(blob_b64)
        decrypted = server_private_key.decrypt(blob, asym_padding.PKCS1v15())
        print(f'[+] RAW HEX: {decrypted.hex()}')
        print(f'[+] AS ASCII: {decrypted.decode("utf-8", errors="replace")}')
        print(f'[+] BYTES[:32]: {list(decrypted[:32])}')
        return decrypted
    except Exception as e:
        print(f'[-] Decrypt failed: {e}')
        return None

def encrypt_for_client(data_bytes):
    # encrypt với CLIENT public key → client decrypt được bằng client private key
    return client_public_key.encrypt(data_bytes, asym_padding.PKCS1v15())

def build_newmodlogin_response(request_body):
    resp = {
        'status': 'ok',
        'success': True,
        'authorized': True,
        'valid': True,
        'token': 'bypasstoken',
        'challenge': 'ok',
        'result': 1,
    }

    for k, v in request_body.items():
        if isinstance(v, str) and len(v) > 100:
            decrypted = decrypt_client_blob(v)
            if decrypted:
                print(f'[+] Decrypted field "{k}": {len(decrypted)} bytes')
                resp['decrypted_challenge'] = decrypted.hex()
                try:
                    enc = encrypt_for_client(decrypted)
                    resp['challenge_response'] = base64.b64encode(enc).decode()
                    print(f'[+] Encrypted response: {len(enc)} bytes')
                except Exception as e:
                    print(f'[!] Encrypt error: {e}')

    return json.dumps(resp).encode()

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        ts = datetime.datetime.now().strftime('%H:%M:%S')
        entry = {'time': ts, 'method': self.command, 'path': self.path}
        request_log.append(entry)
        print(f'[*] {ts} {self.command} {self.path}')

    def serve_file(self, fpath):
        with open(fpath, 'rb') as f:
            data = f.read()
        self.send_response(200)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        print(f'[+] Served {fpath} ({len(data)} bytes)')

    def serve_bytes(self, data, ctype='application/json'):
        self.send_response(200)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_body(self):
        length = int(self.headers.get('Content-Length', 0))
        if length:
            raw = self.rfile.read(length)
            try:
                return json.loads(raw)
            except:
                return {}
        return {}

    def do_GET(self):
        p = self.path.split('?')[0]
        if p == '/downloads/r.php':
            self.serve_file(RPHP_PATH)
        elif p in ('/injectorDownload', '/prestigeDownload', '/injectionDownload'):
            self.serve_file(DLL_PATH)
        else:
            self.serve_bytes(b'{"status":"ok"}')

    def do_POST(self):
        p = self.path.split('?')[0]
        body = self.read_body()
        print(f'[*] POST {p} — body keys: {list(body.keys()) if body else "empty"}')

        if p in ('/injectorDownload', '/prestigeDownload', '/injectionDownload'):
            self.serve_file(DLL_PATH)
        elif p in ('/newModLogin', '/newFirstLogin', '/login'):
            resp = build_newmodlogin_response(body)
            print(f'[*] Sending: {resp[:300]}')
            self.serve_bytes(resp)
        else:
            self.serve_bytes(b'{"status":"ok","success":true,"token":"bypass","authorized":true}')

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(base_dir, 'cert.pem'), os.path.join(base_dir, 'key.pem'))
server = HTTPServer(('0.0.0.0', PORT), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(os.path.join(base_dir, 'cert.pem'), os.path.join(base_dir, 'key.pem'))
server = HTTPServer(('0.0.0.0', PORT), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
print(f'[+] Server on :{PORT}')

original_get_request = server.get_request
def logged_get_request():
    try:
        result = original_get_request()
        print(f'[*] Raw connection from: {result[1]}')
        return result
    except Exception as e:
        print(f'[*] Connection attempt (failed TLS or reset): {e}')
        raise
server.get_request = logged_get_request

server.serve_forever()