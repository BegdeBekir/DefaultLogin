"""Lab / test stub: services that still have their vendor default credentials, for DefaultLogin.

9180  Tomcat Manager       tomcat:s3cret            9187  ActiveMQ console    admin:admin
9181  Grafana              admin:admin              9188  Elasticsearch       elastic:changeme
9182  Zabbix 6.0 API       Admin:zabbix (/zabbix/)  9189  Dell iDRAC Redfish  root:calvin
9183  RabbitMQ management  (changed — none valid)   9190  HPE iLO Redfish     (per-unit password: skipped)
9184  Jenkins              admin:admin              2323  Telnet switch       admin:admin
9185  SonarQube            admin:admin              14330 SQL Server, no encryption   sa:<empty>
9186  Nexus                admin:admin123           14331 SQL Server, TLS login (needs lab_selfsigned.pem)  sa:sa
Every service counts the login attempts it receives (GET /__attempts on the HTTP ones) so tests can check the caps.
"""
import base64
import json
import os
import socket
import ssl
import struct
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ATTEMPTS = {}


def count(port):
    ATTEMPTS[port] = ATTEMPTS.get(port, 0) + 1


def basic_user(headers):
    a = headers.get("Authorization", "")
    if not a.startswith("Basic "):
        return None
    try:
        return tuple(base64.b64decode(a[6:]).decode().split(":", 1))
    except (ValueError, UnicodeDecodeError):
        return None


def app(port):
    """(method, path, headers, body) -> (status, headers, body)"""
    def basic_guard(realm, valid, ok_body="{}"):
        def h(m, path, hd, body):
            cred = basic_user(hd)
            if cred is None:
                return 401, {"WWW-Authenticate": 'Basic realm="%s"' % realm}, "unauthorized"
            count(port)
            if cred == valid:
                return 200, {"Content-Type": "application/json"}, ok_body
            return 401, {"WWW-Authenticate": 'Basic realm="%s"' % realm}, "unauthorized"
        return h

    if port == 9180:
        g = basic_guard("Tomcat Manager Application", ("tomcat", "s3cret"), "<title>/manager</title>Tomcat Web Application Manager")

        def h(m, path, hd, body):
            if path == "/":
                return 200, {}, "<title>Apache Tomcat/9.0.31</title>"
            if path == "/manager/html":
                return g(m, path, hd, body)
            return 404, {}, "not found"
        return h
    if port == 9181:
        def h(m, path, hd, body):
            if path == "/":
                return 302, {"Location": "/login"}, ""
            if path == "/api/health":
                return 200, {"Content-Type": "application/json"}, json.dumps({"commit": "x", "database": "ok", "version": "9.5.2"})
            if path == "/login" and m == "POST":
                count(port)
                d = json.loads(body or "{}")
                if (d.get("user"), d.get("password")) == ("admin", "admin"):
                    return 200, {"Content-Type": "application/json"}, json.dumps({"message": "Logged in"})
                return 401, {"Content-Type": "application/json"}, json.dumps({"message": "Invalid username or password"})
            return 404, {}, "not found"
        return h
    if port == 9182:
        def h(m, path, hd, body):
            if path == "/":
                return 200, {}, "<title>Operations</title>"
            if path == "/zabbix/api_jsonrpc.php" and m == "POST":
                d = json.loads(body or "{}")
                if d.get("method") == "apiinfo.version":
                    return 200, {}, json.dumps({"jsonrpc": "2.0", "result": "6.0.12", "id": 1})
                if d.get("method") == "user.login":
                    count(port)
                    p = d.get("params", {})
                    if "user" in p:
                        return 200, {}, json.dumps({"jsonrpc": "2.0", "error": {"code": -32602, "message": "Invalid params.",
                                                                                 "data": 'Invalid parameter "/": unexpected parameter "user".'}, "id": 1})
                    if (p.get("username"), p.get("password")) == ("Admin", "zabbix"):
                        return 200, {}, json.dumps({"jsonrpc": "2.0", "result": "0424bd59b807674191e7d77572075f33", "id": 1})
                    return 200, {}, json.dumps({"jsonrpc": "2.0", "error": {"code": -32602, "message": "Invalid params.",
                                                                             "data": "Incorrect user name or password or account is temporarily blocked."}, "id": 1})
                if d.get("method") == "user.logout":
                    return 200, {}, json.dumps({"jsonrpc": "2.0", "result": True, "id": 1})
            return 404, {}, "not found"
        return h
    if port == 9183:
        g = basic_guard("RabbitMQ Management", ("admin", "Rabb1t-Prod!"))

        def h(m, path, hd, body):
            if path in ("/api/overview", "/api/whoami"):
                return g(m, path, hd, body)
            return 200, {}, "<title>RabbitMQ Management</title>"
        return h
    if port == 9184:
        def h(m, path, hd, body):
            hdr = {"X-Jenkins": "2.401.3"}
            if path == "/j_spring_security_check" and m == "POST":
                count(port)
                f = dict(urllib.parse.parse_qsl(body))
                ok = (f.get("j_username"), f.get("j_password")) == ("admin", "admin")
                return 302, dict(hdr, Location="/" if ok else "/loginError"), ""
            if path == "/":
                return 403, hdr, "<title>Sign in [Jenkins]</title>"
            return 404, hdr, "not found"
        return h
    if port == 9185:
        def h(m, path, hd, body):
            if path == "/":
                return 200, {}, "<title>SonarQube</title><script>window.baseUrl='';window.serverStatus='UP';</script>"
            if path == "/api/server/version":
                return 200, {"Content-Type": "text/plain"}, "9.9.0.65466"
            if path == "/api/authentication/login" and m == "POST":
                count(port)
                f = dict(urllib.parse.parse_qsl(body))
                return (200, {}, "") if (f.get("login"), f.get("password")) == ("admin", "admin") else (401, {}, "")
            return 404, {}, "not found"
        return h
    if port == 9186:
        g = basic_guard("Sonatype Nexus Repository Manager", ("admin", "admin123"), "[]")

        def h(m, path, hd, body):
            if path == "/":
                return 200, {"Server": "Nexus/3.37.3-02 (OSS)"}, "<title>Nexus Repository Manager</title>"
            if path == "/service/rest/v1/security/users":
                return g(m, path, hd, body)
            return 404, {}, "not found"
        return h
    if port == 9187:
        g = basic_guard("ActiveMQRealm", ("admin", "admin"), "<title>localhost : ActiveMQ Console</title>")
        return lambda m, path, hd, body: g(m, path, hd, body) if path.startswith("/admin") else (200, {}, "<title>Apache ActiveMQ</title>")
    if port == 9188:
        def h(m, path, hd, body):
            cred = basic_user(hd)
            if cred is not None:
                count(port)
            if cred == ("elastic", "changeme"):
                return 200, {"X-elastic-product": "Elasticsearch"}, json.dumps({"username": "elastic", "roles": ["superuser"]})
            return 401, {"WWW-Authenticate": 'Basic realm="security" charset="UTF-8"', "X-elastic-product": "Elasticsearch"}, \
                json.dumps({"error": {"type": "security_exception", "reason": "missing authentication credentials"}, "status": 401})
        return h
    if port in (9189, 9190):
        vendor = "Dell" if port == 9189 else "HPE"
        g = basic_guard("Redfish", ("root", "calvin"))

        def h(m, path, hd, body):
            if path == "/redfish/v1/":
                return 200, {"Content-Type": "application/json"}, json.dumps({"RedfishVersion": "1.11.0", "Vendor": vendor,
                                                                              "Oem": {vendor: {}}, "Systems": {"@odata.id": "/redfish/v1/Systems"}})
            if path == "/redfish/v1/Systems":
                return g(m, path, hd, body)
            return 200, {}, "<title>%s</title>" % ("iDRAC9" if port == 9189 else "iLO 5")
        return h
    raise ValueError(port)


def make_handler(port, fn):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _do(self, m):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n).decode() if n else ""
            path = self.path.split("?")[0]
            if path == "/__attempts":
                st, hd, data = 200, {}, str(ATTEMPTS.get(port, 0))
            else:
                st, hd, data = fn(m, path, self.headers, body)
            data = data.encode()
            self.send_response(st)
            for k, v in hd.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._do("GET")

        def do_POST(self):
            self._do("POST")
    return H


def serve_http(port, host="0.0.0.0", app_port=None):
    srv = ThreadingHTTPServer((host, port), make_handler(app_port or port, app(app_port or port)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --- telnet ------------------------------------------------------------------------------------------------------------
def telnet_session(c, valid=("admin", "admin"), port=2323):
    try:
        c.sendall(bytes([255, 251, 1, 255, 251, 3]) + b"\r\nUser Access Verification\r\n\r\nUsername: ")
        def line():
            b = b""
            while not b.endswith(b"\n") and not b.endswith(b"\r"):
                ch = c.recv(1)
                if not ch:
                    raise ConnectionError
                if ch[0] == 255:
                    c.recv(2)
                    continue
                if ch in (b"\n", b"\x00") and not b:  # the rest of the previous CR LF
                    continue
                b += ch
            return b.strip().decode("latin-1")
        user = line()
        c.sendall(b"Password: ")
        pw = line()
        count(port)
        if (user, pw) == valid:
            c.sendall(b"\r\nsw-core-01#")
            line()
        else:
            c.sendall(b"\r\n% Authentication failed\r\n\r\nUsername: ")
    except (OSError, ConnectionError):
        pass
    finally:
        c.close()


# --- SQL Server ---------------------------------------------------------------------------------------------------------
def tds(ptype, payload):
    return struct.pack(">BBHHBB", ptype, 1, 8 + len(payload), 0, 1, 0) + payload


def read_tds(recv):
    out = b""
    while True:
        h = recv(8)
        out += recv(struct.unpack(">H", h[2:4])[0] - 8)
        if h[1] & 1:
            return out


def prelogin_reply(enc):
    opts = [(0, bytes([15, 0]) + struct.pack(">H", 2000) + b"\x00\x00"), (1, bytes([enc])), (2, b"\x00"), (3, b""), (4, b"\x00")]
    off, head, data = len(opts) * 5 + 1, b"", b""
    for t, v in opts:
        head += struct.pack(">BHH", t, off + len(data), len(v))
        data += v
    return tds(0x04, head + b"\xff" + data)


def decode_login(p):
    u_off, u_len, p_off, p_len = struct.unpack("<HHHH", p[40:48])
    user = p[u_off:u_off + 2 * u_len].decode("utf-16-le")
    raw = bytes(((b ^ 0xA5) >> 4 | ((b ^ 0xA5) << 4) & 0xF0) for b in p[p_off:p_off + 2 * p_len])
    return user, raw.decode("utf-16-le")


def login_reply(ok, user):
    if ok:
        prog = "Microsoft SQL Server".encode("utf-16-le")
        body = struct.pack("<BI", 1, 0x74000004) + bytes([len(prog) // 2]) + prog + bytes([15, 0, 7, 208])
        return tds(0x04, b"\xad" + struct.pack("<H", len(body)) + body + b"\xfd" + b"\x00" * 12)
    msg = ("Login failed for user '%s'." % user).encode("utf-16-le")
    srv = "SQL01".encode("utf-16-le")
    body = struct.pack("<iBB", 18456, 1, 14) + struct.pack("<H", len(msg) // 2) + msg + bytes([len(srv) // 2]) + srv + b"\x00" \
        + struct.pack("<i", 1)
    return tds(0x04, b"\xaa" + struct.pack("<H", len(body)) + body + b"\xfd\x02\x00" + b"\x00" * 10)


def mssql_session(c, valid, enc, pem, port):
    try:
        def rx(n):
            b = b""
            while len(b) < n:
                ch = c.recv(n - len(b))
                if not ch:
                    raise ConnectionError
                b += ch
            return b
        read_tds(rx)
        c.sendall(prelogin_reply(enc))
        if enc == 2:
            user, pw = decode_login(read_tds(rx))
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pem)
            inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            t = ctx.wrap_bio(inc, out, server_side=True)
            while True:
                inc.write(read_tds(rx))
                try:
                    t.do_handshake()
                    data = out.read()
                    if data:
                        c.sendall(tds(0x12, data))
                    break
                except ssl.SSLWantReadError:
                    c.sendall(tds(0x12, out.read()))
            buf = b""
            while True:
                try:
                    buf += t.read(65536)
                    if len(buf) >= 8 and len(buf) >= struct.unpack(">H", buf[2:4])[0]:
                        break
                except ssl.SSLWantReadError:
                    ch = c.recv(65536)
                    if not ch:
                        raise ConnectionError
                    inc.write(ch)
            user, pw = decode_login(buf[8:])
        count(port)
        reply = login_reply((user, pw) == valid, user)
        if enc in (1, 3):
            t.write(reply)
            c.sendall(out.read())
        else:
            c.sendall(reply)
    except (OSError, ConnectionError, ssl.SSLError, struct.error):
        pass
    finally:
        c.close()


def serve_tcp(port, fn, host="0.0.0.0"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(16)

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            c.settimeout(10)
            threading.Thread(target=fn, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


HTTP_PORTS = list(range(9180, 9191))

if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    for p in HTTP_PORTS:
        serve_http(p, host)
    serve_tcp(2323, telnet_session, host)
    serve_tcp(14330, lambda c: mssql_session(c, ("sa", ""), 2, None, 14330), host)
    pem = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab_selfsigned.pem")
    if os.path.exists(pem):
        serve_tcp(14331, lambda c: mssql_session(c, ("sa", "sa"), 1, pem, 14331), host)
    threading.Event().wait()
