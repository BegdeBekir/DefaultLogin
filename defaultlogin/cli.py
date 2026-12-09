"""DefaultLogin — opt-in check of vendor default credentials on the services that ship with them: Tomcat Manager,
Jenkins, Grafana, Zabbix, SonarQube, Nexus, RabbitMQ, ActiveMQ, Elasticsearch, server BMCs over Redfish (iDRAC,
Supermicro, XClarity, CIMC ...), MySQL / MariaDB, PostgreSQL, SQL Server and Telnet devices.

This is the one tool of the set that logs in. It refuses to run without --i-have-permission, tries a short built-in
list of documented vendor defaults (never a wordlist, never domain accounts), stops at the first account that works,
caps attempts per service (--max-attempts, default 3), waits between attempts (--delay) and logs out / closes
cleanly. A successful login is used only to confirm the credentials: nothing is read beyond the login response."""
from __future__ import annotations

import base64
import ftplib
import functools
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.parse

from . import __version__
from . import _core as core

CONNECT_TIMEOUT = [2.0]
CRLF = bytes([13, 10])
HTTP_PORTS = [80, 443, 3000, 8080, 8081, 8443, 8161, 9000, 9200, 15672]
DEFAULT_PORTS = [21, 23, 1433, 3306, 5432, 6379] + HTTP_PORTS
TLS_PORTS = {443, 8443, 9443, 10443, 4443}
HTTP_NAMES = {"http", "https", "http-alt", "https-alt", "http-proxy", "www", "ssl/http"}

# service -> (label, severity when a default works, [(user, password), ...] most common first)
SERVICES = {
    "tomcat": ("Tomcat Manager", "critical", [("tomcat", "s3cret"), ("admin", "admin"), ("tomcat", "tomcat"), ("admin", ""),
                                              ("manager", "manager")]),
    "jenkins": ("Jenkins", "critical", [("admin", "admin"), ("admin", "password"), ("jenkins", "jenkins")]),
    "grafana": ("Grafana", "high", [("admin", "admin")]),
    "zabbix": ("Zabbix", "critical", [("Admin", "zabbix"), ("guest", "")]),
    "sonarqube": ("SonarQube", "high", [("admin", "admin")]),
    "nexus": ("Nexus Repository", "high", [("admin", "admin123")]),
    "rabbitmq": ("RabbitMQ management", "high", [("guest", "guest"), ("admin", "admin")]),
    "activemq": ("ActiveMQ console", "high", [("admin", "admin")]),
    "elasticsearch": ("Elasticsearch", "critical", [("elastic", "changeme"), ("elastic", "elastic")]),
    "redfish": ("BMC (Redfish)", "critical", [("root", "calvin"), ("ADMIN", "ADMIN"), ("USERID", "PASSW0RD"), ("admin", "password"),
                                              ("admin", "admin")]),
    "mysql": ("MySQL / MariaDB", "critical", [("root", ""), ("root", "root"), ("root", "mysql"), ("root", "password")]),
    "postgresql": ("PostgreSQL", "critical", [("postgres", "postgres"), ("postgres", ""), ("postgres", "password")]),
    "mssql": ("SQL Server", "critical", [("sa", ""), ("sa", "sa"), ("sa", "password")]),
    "telnet": ("Telnet", "high", [("admin", "admin"), ("root", "root"), ("cisco", "cisco"), ("admin", "password"), ("admin", "")]),
    "redis": ("Redis", "critical", [("", "foobared"), ("", "redis"), ("", "password"), ("", "admin"), ("default", "redis")]),
    "ftp": ("FTP", "high", [("admin", "admin"), ("ftp", "ftp"), ("admin", "password"), ("root", "root"), ("user", "user")]),
}
# a BMC vendor's one documented default (Redfish service root names the vendor; HPE iLO ships a per-unit password)
REDFISH_VENDOR = {"dell": [("root", "calvin")], "supermicro": [("ADMIN", "ADMIN")], "lenovo": [("USERID", "PASSW0RD")],
                  "ibm": [("USERID", "PASSW0RD")], "cisco": [("admin", "password")], "fujitsu": [("admin", "admin")],
                  "huawei": [("Administrator", "Admin@9000")], "ami": [("admin", "admin")], "asrockrack": [("admin", "admin")],
                  "hpe": [], "hp": []}
PANEL_SERVICE = {"Tomcat Manager": "tomcat", "Zabbix": "zabbix", "Dell iDRAC": "redfish", "Supermicro BMC": "redfish",
                 "Lenovo XClarity Controller": "redfish", "IBM IMM": "redfish", "Cisco IMC": "redfish", "AMI MegaRAC": "redfish",
                 "Fujitsu iRMC": "redfish", "Huawei iBMC": "redfish", "HPE iLO": "redfish"}
WHY = {"tomcat": "the manager deploys WAR files: code execution on the server", "jenkins": "the script console runs Groovy on the "
       "controller and every agent", "grafana": "data-source credentials and every dashboard", "zabbix": "Zabbix scripts run "
       "commands on every monitored host", "sonarqube": "the source code of every analysed project and its tokens",
       "nexus": "every artifact (and publishing new ones into builds)", "rabbitmq": "every queue and message, and user management",
       "activemq": "every queue and message", "elasticsearch": "the 'elastic' superuser: every index",
       "redfish": "full control of the server below the operating system (power, console, virtual media, firmware)",
       "mysql": "the database superuser: every database and often files on the server", "postgresql": "the database superuser: "
       "every database and command execution through COPY ... PROGRAM", "mssql": "the 'sa' sysadmin: every database and "
       "command execution through xp_cmdshell", "telnet": "an administrative shell on the device, over clear text",
       "redis": "every key, and on many builds file writes through CONFIG SET dir / dbfilename (code execution as the Redis user)",
       "ftp": "the account's files, read and (usually) write, over clear text"}


class Unverified(Exception):
    """The login could not be decided (protocol path not supported)."""


def connect(host, port, timeout):
    s = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT[0])
    s.settimeout(timeout)
    return s


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise ConnectionError("closed")
        b += c
    return b


def is_ip(h):
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in h else socket.AF_INET, h)
        return True
    except OSError:
        return False


# --- HTTP ---------------------------------------------------------------------------------------------------------------
class Web:
    def __init__(self, host, port, timeout, tls=None):
        self.host, self.port, self.timeout, self.tls = host, port, timeout, tls

    def _once(self, method, path, tls, body, headers):
        try:
            raw = socket.create_connection((self.host, self.port), timeout=CONNECT_TIMEOUT[0])
            raw.settimeout(self.timeout)
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                raw = ctx.wrap_socket(raw, server_hostname=None if is_ip(self.host) else self.host)
            c = (http.client.HTTPSConnection if tls else http.client.HTTPConnection)(self.host, self.port, timeout=self.timeout)
            c.sock = raw
            h = {"User-Agent": "defaultlogin/%s" % __version__, "Accept": "*/*", "Connection": "close"}
            h.update(headers or {})
            c.request(method, path, body=body, headers=h)
            r = c.getresponse()
            data = r.read(1 << 18)
            c.close()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, data
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError):
            return None

    def req(self, method, path, body=None, headers=None):
        if self.tls is None:
            for tls in ([True, False] if self.port in TLS_PORTS else [False, True]):
                r = self._once(method, path, tls, body, headers)
                if r is not None and not (not tls and r[0] == 400 and re.search(rb"https|tls|ssl", r[2][:2000], re.I)):
                    self.tls = tls
                    return r
            return None
        return self._once(method, path, self.tls, body, headers)

    def basic(self, path, user, pw, method="GET"):
        tok = base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()
        return self.req(method, path, headers={"Authorization": "Basic " + tok})


def as_json(r):
    try:
        return json.loads(r[2].decode("utf-8", "replace")) if r else None
    except ValueError:
        return None


def basic_result(r, restricted=(403,)):
    if r is None:
        return "error", "no answer"
    if r[0] == 401:
        return "invalid", ""
    if r[0] in restricted:
        return "restricted", "credentials accepted, but the account lacks the role for this page (HTTP %d)" % r[0]
    if 200 <= r[0] < 300:
        return "valid", ""
    return "error", "HTTP %d" % r[0]


def detect_http(web):
    """[(service, base path, extra)] for the default-credential services this web port runs."""
    out = []
    root = web.req("GET", "/")
    if root is None:
        return out
    hdrs, body = root[1], root[2][:200000].decode("utf-8", "replace")
    if "x-jenkins" in hdrs or re.search(r"<title>[^<]*Jenkins", body):
        out.append(("jenkins", "/", {}))
    if re.search(r"nexus", hdrs.get("server", ""), re.I) or "Nexus Repository Manager" in body:
        out.append(("nexus", "/", {}))
    if hdrs.get("x-elastic-product") == "Elasticsearch" or b"security_exception" in root[2][:2000]:
        out.append(("elasticsearch", "/", {}))
    r = web.req("GET", "/manager/html")
    if r and r[0] == 401 and "Tomcat Manager" in r[1].get("www-authenticate", ""):
        out.append(("tomcat", "/manager/html", {}))
    r = web.req("GET", "/api/health")
    j = as_json(r)
    if isinstance(j, dict) and "database" in j and "version" in j:
        out.append(("grafana", "/", {"version": j.get("version")}))
    r = web.req("GET", "/api/overview")
    if r and r[0] == 401 and "RabbitMQ" in r[1].get("www-authenticate", ""):
        out.append(("rabbitmq", "/", {}))
    r = web.req("GET", "/admin/")
    if r and r[0] == 401 and "activemq" in r[1].get("www-authenticate", "").lower():
        out.append(("activemq", "/", {}))
    r = web.req("GET", "/api/server/version")
    if r and r[0] == 200 and re.match(rb"\d+\.\d+", r[2][:20]) and "sonar" in body.lower():
        out.append(("sonarqube", "/", {}))
    for base in ("/", "/zabbix/"):
        z = zabbix_call(web, base, "apiinfo.version", {})
        if isinstance(z, dict) and isinstance(z.get("result"), str):
            out.append(("zabbix", base, {"version": z["result"]}))
            break
    r = web.req("GET", "/redfish/v1/")
    j = as_json(r)
    if isinstance(j, dict) and "RedfishVersion" in j:
        out.append(("redfish", "/redfish/v1/", {"vendor": redfish_vendor(j)}))
    return out


def redfish_vendor(root: dict) -> str:
    v = str(root.get("Vendor") or "")
    if not v and isinstance(root.get("Oem"), dict) and root["Oem"]:
        v = next(iter(root["Oem"]))
    return v.lower().replace(" ", "")


def zabbix_call(web, base, method, params, auth=None):
    body = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
    if auth:
        body["auth"] = auth
    r = web.req("POST", base.rstrip("/") + "/api_jsonrpc.php", json.dumps(body).encode(), {"Content-Type": "application/json-rpc"})
    return as_json(r)


def try_http(service, web, base, user, pw, extra):
    if service == "tomcat":
        return basic_result(web.basic(base, user, pw))
    if service == "rabbitmq":
        return basic_result(web.basic("/api/whoami", user, pw))
    if service == "activemq":
        return basic_result(web.basic("/admin/", user, pw))
    if service == "elasticsearch":
        return basic_result(web.basic("/_security/_authenticate", user, pw))
    if service == "nexus":
        return basic_result(web.basic("/service/rest/v1/security/users", user, pw))
    if service == "redfish":
        return basic_result(web.basic(base.rstrip("/") + "/Systems", user, pw))
    if service == "grafana":
        r = web.req("POST", "/login", json.dumps({"user": user, "password": pw}).encode(), {"Content-Type": "application/json"})
        if r and r[0] == 200:
            return "valid", ""
        return ("invalid", "") if r and r[0] in (401, 403) else ("error", "HTTP %s" % (r[0] if r else "-"))
    if service == "sonarqube":
        r = web.req("POST", "/api/authentication/login", urllib.parse.urlencode({"login": user, "password": pw}).encode(),
                    {"Content-Type": "application/x-www-form-urlencoded"})
        if r and r[0] == 200:
            return "valid", ""
        return ("invalid", "") if r and r[0] == 401 else ("error", "HTTP %s" % (r[0] if r else "-"))
    if service == "jenkins":
        r = web.req("POST", "/j_spring_security_check", urllib.parse.urlencode({"j_username": user, "j_password": pw, "from": "/",
                                                                                 "Submit": "Sign in"}).encode(),
                    {"Content-Type": "application/x-www-form-urlencoded"})
        if r and r[0] in (301, 302, 303):
            return ("invalid", "") if "loginError" in r[1].get("location", "") else ("valid", "")
        return "error", "HTTP %s" % (r[0] if r else "-")
    if service == "zabbix":
        ver = extra.get("version", "")
        key = "username" if ver and tuple(int(x) for x in re.findall(r"\d+", ver)[:2]) >= (5, 4) else "user"
        z = zabbix_call(web, base, "user.login", {key: user, "password": pw})
        if isinstance(z, dict) and isinstance(z.get("result"), str):
            zabbix_call(web, base, "user.logout", [], auth=z["result"])
            return "valid", ""
        err = json.dumps(z.get("error", "")) if isinstance(z, dict) else ""
        if re.search(r"incorrect|password|blocked|login name", err, re.I):
            return ("invalid", "") if "blocked" not in err.lower() else ("error", "account temporarily blocked")
        return "error", err[:100] or "no answer"
    return "error", "unknown service"


# --- MySQL / MariaDB ----------------------------------------------------------------------------------------------------
def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def mysql_scramble(plugin: str, pw: str, salt: bytes) -> bytes:
    if not pw:
        return b""
    p = pw.encode()
    if plugin == "caching_sha2_password":
        h1 = hashlib.sha256(p).digest()
        return xor(h1, hashlib.sha256(hashlib.sha256(h1).digest() + salt).digest())
    if plugin == "mysql_clear_password":
        return p + b"\x00"
    h1 = hashlib.sha1(p).digest()
    return xor(h1, hashlib.sha1(salt + hashlib.sha1(h1).digest()).digest())


def mysql_packet(s):
    hdr = recv_exact(s, 4)
    return hdr[3], recv_exact(s, int.from_bytes(hdr[:3], "little"))


def mysql_send(s, seq, payload):
    s.sendall(len(payload).to_bytes(3, "little") + bytes([seq & 0xFF]) + payload)


def try_mysql(host, port, user, pw, timeout):
    s = connect(host, port, timeout)
    try:
        seq, body = mysql_packet(s)
        if body[:1] == b"\xff":
            return "error", body[3:].decode("utf-8", "replace").lstrip("#")[:100]
        end = body.index(b"\x00", 1)
        p = end + 1 + 4
        salt = body[p:p + 8]
        p += 9
        p += 2  # capability flags (low)
        plugin = "mysql_native_password"
        if len(body) > p:
            auth_len = body[p + 5]
            p += 16
            n = max(13, auth_len - 8)
            salt += body[p:p + n].rstrip(b"\x00")[:12]
            p += n
            plugin = body[p:].split(b"\x00")[0].decode() or plugin
        caps = 0x1 | 0x4 | 0x200 | 0x2000 | 0x8000 | 0x80000
        auth = mysql_scramble(plugin, pw, salt)
        pkt = struct.pack("<IIB", caps, 1 << 24, 33) + b"\x00" * 23 + user.encode() + b"\x00" + bytes([len(auth)]) + auth \
            + plugin.encode() + b"\x00"
        mysql_send(s, seq + 1, pkt)
        for _ in range(4):
            seq, body = mysql_packet(s)
            if body[:1] == b"\x00":
                mysql_send(s, 0, b"\x01")  # COM_QUIT
                return "valid", ""
            if body[:1] == b"\xff":
                code = struct.unpack("<H", body[1:3])[0]
                msg = body[3:].decode("utf-8", "replace").lstrip("#")
                return ("invalid", "") if code == 1045 else ("error", "error %d: %s" % (code, msg[:80]))
            if body[:1] == b"\xfe":  # AuthSwitchRequest
                parts = body[1:].split(b"\x00", 1)
                plugin = parts[0].decode()
                salt = parts[1].rstrip(b"\x00")[:20] if len(parts) > 1 else salt
                mysql_send(s, seq + 1, mysql_scramble(plugin, pw, salt))
                continue
            if body[:1] == b"\x01":  # caching_sha2 more data
                if body[1:2] == b"\x03":  # fast auth success: OK follows
                    continue
                if body[1:2] == b"\x04":
                    raise Unverified("caching_sha2_password asks for full authentication (needs TLS or the server's RSA key)")
            return "error", "unexpected packet 0x%02x" % body[0]
        return "error", "no final answer"
    finally:
        s.close()


# --- PostgreSQL ---------------------------------------------------------------------------------------------------------
def pg_msg(s):
    t = recv_exact(s, 1)
    n = struct.unpack(">i", recv_exact(s, 4))[0]
    return t, recv_exact(s, n - 4)


def pg_send(s, t: bytes, payload: bytes):
    s.sendall(t + struct.pack(">i", len(payload) + 4) + payload)


def pg_fields(body: bytes) -> dict:
    return {p[:1].decode(): p[1:].decode("utf-8", "replace") for p in body.split(b"\x00") if p}


def try_postgresql(host, port, user, pw, timeout):
    s = connect(host, port, timeout)
    try:
        params = b"user\x00%s\x00database\x00postgres\x00application_name\x00defaultlogin\x00\x00" % user.encode()
        s.sendall(struct.pack(">ii", 8 + len(params), 196608) + params)
        nonce = first_bare = None
        asked = False
        for _ in range(8):
            t, body = pg_msg(s)
            if t == b"E":
                e = pg_fields(body)
                if e.get("C") == "28P01":
                    return "invalid", ""
                if e.get("C") == "3D000" and asked:  # authenticated, then the database was missing
                    return "valid", ""
                return "error", "%s %s" % (e.get("C", ""), e.get("M", "")[:90])
            if t != b"R":
                return "error", "unexpected message %r" % t
            code = struct.unpack(">i", body[:4])[0]
            if code == 0:
                s.sendall(b"X\x00\x00\x00\x04")
                return "valid", "" if asked else "no password asked: pg_hba.conf 'trust' for this host (any password works)"
            asked = True
            if code == 3:
                pg_send(s, b"p", pw.encode() + b"\x00")
            elif code == 5:
                inner = hashlib.md5(pw.encode() + user.encode()).hexdigest()
                pg_send(s, b"p", b"md5" + hashlib.md5(inner.encode() + body[4:8]).hexdigest().encode() + b"\x00")
            elif code == 10:
                if b"SCRAM-SHA-256" not in body[4:].split(b"\x00"):
                    raise Unverified("SASL without SCRAM-SHA-256")
                nonce = base64.b64encode(os.urandom(18)).decode()
                first_bare = "n=,r=" + nonce
                msg = ("n,," + first_bare).encode()
                pg_send(s, b"p", b"SCRAM-SHA-256\x00" + struct.pack(">i", len(msg)) + msg)
            elif code == 11:
                server_first = body[4:].decode()
                f = dict(x.split("=", 1) for x in server_first.split(","))
                salted = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(f["s"]), int(f["i"]))
                ck = hmac.new(salted, b"Client Key", "sha256").digest()
                without = "c=biws,r=" + f["r"]
                auth_msg = ",".join((first_bare, server_first, without)).encode()
                proof = xor(ck, hmac.new(hashlib.sha256(ck).digest(), auth_msg, "sha256").digest())
                pg_send(s, b"p", (without + ",p=" + base64.b64encode(proof).decode()).encode())
            elif code == 12:
                continue
            else:
                raise Unverified("authentication method %d" % code)
        return "error", "no final answer"
    finally:
        s.close()


# --- SQL Server ---------------------------------------------------------------------------------------------------------
def tds_packet(ptype: int, payload: bytes, pid: int = 1) -> bytes:
    return struct.pack(">BBHHBB", ptype, 1, 8 + len(payload), 0, pid, 0) + payload


def tds_prelogin() -> bytes:
    opts = [(0, b"\x00" * 6), (1, b"\x00"), (2, b"\x00"), (3, b"\x00" * 4), (4, b"\x00")]
    off, head, data = len(opts) * 5 + 1, b"", b""
    for tok, val in opts:
        head += struct.pack(">BHH", tok, off + len(data), len(val))
        data += val
    return tds_packet(0x12, head + b"\xff" + data)


def tds_read(recv) -> bytes:
    """One TDS message (packets until EOM) through ``recv(n)``."""
    out = b""
    while True:
        hdr = recv(8)
        out += recv(struct.unpack(">H", hdr[2:4])[0] - 8)
        if hdr[1] & 0x01:
            return out


def login7(user: str, pw: str, host: str) -> bytes:
    def u(x):
        return x.encode("utf-16-le")
    enc_pw = bytes((((b << 4) & 0xF0) | (b >> 4)) ^ 0xA5 for b in u(pw))
    fields = [u("defaultlogin"), u(user), enc_pw, u("defaultlogin"), u(host), b"", u("defaultlogin"), b"", b""]
    off, data, ptrs = 94, b"", b""
    for f in fields:  # offsets in bytes, lengths in UTF-16 characters
        ptrs += struct.pack("<HH", off + len(data), len(f) // 2)
        data += f
    ptrs += b"\x00" * 6  # ClientID
    ptrs += struct.pack("<HH", off + len(data), 0) * 3 + struct.pack("<I", 0)  # SSPI, AtchDBFile, ChangePassword, cbSSPILong
    fixed = struct.pack("<IIIIII", 0, 0x74000004, 4096, 7, os.getpid() & 0xFFFF, 0) + bytes([0xE0, 0x03, 0x00, 0x00]) \
        + struct.pack("<iI", 0, 0x409)
    body = fixed + ptrs + data
    body = struct.pack("<I", len(body)) + body[4:]
    return tds_packet(0x10, body)


def tds_login_result(msg: bytes):
    i = 0
    while i + 3 <= len(msg):
        tok = msg[i]
        if tok in (0xE3, 0xAB, 0xAA, 0xAD):
            ln = struct.unpack("<H", msg[i + 1:i + 3])[0]
            if tok == 0xAD:
                return "valid", ""
            if tok == 0xAA:
                num = struct.unpack("<i", msg[i + 3:i + 7])[0]
                if num == 18456:
                    return "invalid", ""
                mlen = struct.unpack("<H", msg[i + 9:i + 11])[0]
                return "error", "error %d: %s" % (num, msg[i + 11:i + 11 + 2 * mlen].decode("utf-16-le", "replace")[:80])
            i += 3 + ln
        else:
            break
    return "error", "no LOGINACK"


def try_mssql(host, port, user, pw, timeout):
    s = connect(host, port, timeout)
    try:
        s.sendall(tds_prelogin())
        pre = tds_read(lambda n: recv_exact(s, n))
        opts, i = {}, 0
        while i < len(pre) and pre[i] != 0xFF:
            tok, off, ln = struct.unpack(">BHH", pre[i:i + 5])
            opts[tok] = pre[off:off + ln]
            i += 5
        enc = opts.get(1, b"\x02")[0]
        if enc == 2:  # no encryption at all
            s.sendall(login7(user, pw, host))
            return tds_login_result(tds_read(lambda n: recv_exact(s, n)))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            pass
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(inc, out)
        for _ in range(10):  # TLS handshake carried in PRELOGIN packets
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                data = out.read()
                if data:
                    s.sendall(tds_packet(0x12, data))
                inc.write(tds_read(lambda n: recv_exact(s, n)))
        else:
            raise Unverified("TLS handshake did not finish")
        data = out.read()
        if data:
            s.sendall(tds_packet(0x12, data))
        tls.write(login7(user, pw, host))
        s.sendall(out.read())
        if enc == 0:  # ENCRYPT_OFF: only the login packet is encrypted
            return tds_login_result(tds_read(lambda n: recv_exact(s, n)))
        buf = bytearray()

        def recv_tls(n):
            while len(buf) < n:
                try:
                    buf.extend(tls.read(65536))
                except ssl.SSLWantReadError:
                    chunk = s.recv(65536)
                    if not chunk:
                        raise ConnectionError("closed")
                    inc.write(chunk)
            r = bytes(buf[:n])
            del buf[:n]
            return r
        return tds_login_result(tds_read(recv_tls))
    finally:
        s.close()


# --- Telnet -------------------------------------------------------------------------------------------------------------
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
LOGIN_PROMPT = re.compile(rb"(login|username|user name|user)\s*:\s*$", re.I)
PASS_PROMPT = re.compile(rb"password\s*:\s*$", re.I)
FAIL = re.compile(rb"incorrect|invalid|failed|denied|bad password|authentication fail|login:\s*$|username:\s*$", re.I)
SHELL = re.compile(rb"[#>$%]\s*$")


class Telnet:
    def __init__(self, s):
        self.s, self.buf = s, b""

    def _feed(self, data):
        out, i = b"", 0
        while i < len(data):
            b = data[i]
            if b == IAC and i + 1 < len(data):
                cmd = data[i + 1]
                if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
                    opt = data[i + 2]
                    if cmd == DO:
                        self.s.sendall(bytes([IAC, WONT, opt]))
                    elif cmd == WILL:
                        self.s.sendall(bytes([IAC, DO if opt in (1, 3) else DONT, opt]))
                    i += 3
                    continue
                if cmd == SB:
                    j = data.find(bytes([IAC, SE]), i)
                    i = j + 2 if j >= 0 else len(data)
                    continue
                i += 2
                continue
            out += bytes([b])
            i += 1
        return out

    def until(self, *rxs, wait=4.0):
        end = time.time() + wait
        while time.time() < end:
            for k, rx in enumerate(rxs):
                if rx.search(self.buf[-200:].rstrip(b"\x00")):
                    return k
            try:
                self.s.settimeout(max(0.1, end - time.time()))
                chunk = self.s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            self.buf += self._feed(chunk)
        for k, rx in enumerate(rxs):
            if rx.search(self.buf[-200:].rstrip(b"\x00")):
                return k
        return -1


def try_telnet(host, port, user, pw, timeout):
    s = connect(host, port, timeout)
    try:
        t = Telnet(s)
        k = t.until(LOGIN_PROMPT, PASS_PROMPT, wait=timeout)
        if k == -1:
            raise Unverified("no login prompt")
        if k == 0:
            s.sendall(user.encode() + b"\r\n")
            t.buf = b""
            if t.until(PASS_PROMPT, wait=timeout) != 0:
                raise Unverified("no password prompt after the user name")
        t.buf = b""
        s.sendall(pw.encode() + b"\r\n")
        k = t.until(FAIL, SHELL, wait=timeout)
        if k == 1 and not FAIL.search(t.buf[-200:]):
            try:
                s.sendall(b"exit\r\n")
            except OSError:
                pass
            return "valid", "prompt: %s" % t.buf.strip().splitlines()[-1][-40:].decode("latin-1") if t.buf.strip() else ""
        if k == 0:
            return "invalid", ""
        raise Unverified("no recognisable answer after the password")
    finally:
        s.close()


def try_redis(host, port, user, pw, timeout):
    """AUTH <password> (or AUTH <user> <password> for an ACL user): +OK valid, -WRONGPASS / -ERR invalid password invalid."""
    s = connect(host, port, timeout)
    try:
        s.sendall(b"PING" + CRLF)
        first = s.recv(256)
        if first.startswith(b"+PONG"):
            raise Unverified("no password set: PING answered without AUTH (DBExposure reports this)")
        if not first.startswith(b"-"):
            raise Unverified("not a Redis answer")
        args = [user, pw] if user else [pw]
        cmd = b"*%d" % (len(args) + 1) + CRLF + b"$4" + CRLF + b"AUTH" + CRLF
        for a in args:
            b = a.encode()
            cmd += b"$%d" % len(b) + CRLF + b + CRLF
        s.sendall(cmd)
        r = s.recv(256)
        if r.startswith(b"+OK"):
            return "valid", "AUTH accepted"
        if b"WRONGPASS" in r or b"invalid" in r.lower():
            return "invalid", ""
        raise Unverified(r[:60].decode("latin-1", "replace").strip())
    finally:
        s.close()


def try_ftp(host, port, user, pw, timeout):
    f = ftplib.FTP(timeout=timeout)
    try:
        f.connect(host, port, timeout=min(timeout, CONNECT_TIMEOUT[0] + timeout))
        try:
            f.login(user, pw)
            return "valid", "230 " + (f.lastresp or "")
        except ftplib.error_perm as e:
            if str(e)[:3] in ("530", "430"):
                return "invalid", ""
            raise Unverified(str(e)[:60])
    except (ftplib.Error, EOFError) as e:
        raise Unverified(str(e)[:60])
    finally:
        try:
            f.close()
        except OSError:
            pass


def sniff(host, port, timeout) -> str:
    """Which socket service a port with no well-known number speaks ('' = try HTTP)."""
    try:
        s = connect(host, port, timeout)
    except OSError:
        return ""
    try:
        s.settimeout(1.5)
        try:
            data = s.recv(512)
        except socket.timeout:
            data = b""
        if data[:1] == bytes([IAC]) or re.search(rb"(login|username|password)\s*:\s*$", data, re.I):
            return "telnet"
        if len(data) > 5 and data[3] == 0 and data[4] == 0x0A:
            return "mysql"
        if re.match(rb"220[ -]", data) and b"SMTP" not in data[:80].upper():
            return "ftp"
        if data:
            return ""
    except OSError:
        return ""
    finally:
        s.close()
    # a silent port: the one-packet probes answer in milliseconds; HTTP (plain, then TLS) is the slow one, so it goes last
    try:
        s = connect(host, port, min(timeout, 3.0))
        s.settimeout(1.0)
        s.sendall(b"PING" + CRLF)
        r = s.recv(64)
        if r.startswith(b"+PONG") or r.startswith(b"-NOAUTH") or b"Authentication required" in r:
            return "redis"
    except OSError:
        pass
    finally:
        s.close()
    try:
        s = connect(host, port, min(timeout, 3.0))
        s.sendall(tds_prelogin())
        try:
            hdr = s.recv(8)
        except socket.timeout:
            hdr = b""
        if len(hdr) == 8 and hdr[0] == 0x04:
            return "mssql"
    except OSError:
        return ""
    finally:
        s.close()
    try:
        s = connect(host, port, min(timeout, 3.0))
        s.settimeout(1.0)
        s.sendall(struct.pack(">ii", 8, 80877103))
        if s.recv(1) in (b"S", b"N"):
            return "postgresql"
    except OSError:
        pass
    finally:
        s.close()
    return ""                                              # HTTP detection takes it from here


SOCKET_TRY = {"mysql": try_mysql, "postgresql": try_postgresql, "mssql": try_mssql, "telnet": try_telnet, "redis": try_redis,
              "ftp": try_ftp}
PORT_SERVICE = {3306: "mysql", 5432: "postgresql", 1433: "mssql", 23: "telnet", 2323: "telnet", 6379: "redis", 21: "ftp"}
NAME_SERVICE = {"mysql": "mysql", "mariadb": "mysql", "postgresql": "postgresql", "postgres": "postgresql", "ms-sql-s": "mssql",
                "mssql": "mssql", "telnet": "telnet", "redis": "redis", "ftp": "ftp"}


def creds_for(service, args, extra):
    if args.creds:
        lst = list(args.creds)
    else:
        lst = list(SERVICES[service][2])
        if service == "redfish" and extra.get("vendor") is not None:
            v = extra["vendor"]
            match = next((c for k, c in REDFISH_VENDOR.items() if k and k in v), None)
            if match is not None:
                lst = match
    if args.user:
        lst = [c for c in lst if c[0] in args.user]
    return lst[:args.max_attempts]


def audit(t: core.Target, args):
    hints = args._hints.get((t.host, t.port), [])
    plan = []  # (service, base, extra, web)
    svc = (t.service or "").lower()
    sock_service = PORT_SERVICE.get(t.port) or NAME_SERVICE.get(svc)
    try:
        socket.create_connection((t.host, t.port), timeout=CONNECT_TIMEOUT[0]).close()
    except OSError:
        return None
    if not sock_service and not hints and t.port not in HTTP_PORTS and svc not in HTTP_NAMES:
        sock_service = sniff(t.host, t.port, args.timeout)
    if sock_service:
        plan.append((sock_service, "", {}, None))
    else:
        web = Web(t.host, t.port, args.timeout)
        if hints:
            for panel, url in hints:
                service = PANEL_SERVICE.get(panel)
                if not service:
                    continue
                path = urllib.parse.urlparse(url).path or "/"
                web.tls = url.startswith("https")
                extra = {}
                if service == "zabbix":
                    base = path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"
                    z = zabbix_call(web, base, "apiinfo.version", {})
                    extra["version"] = z.get("result") if isinstance(z, dict) and isinstance(z.get("result"), str) else ""
                    path = base
                elif service == "redfish":
                    j = as_json(web.req("GET", "/redfish/v1/"))
                    if not isinstance(j, dict):
                        continue
                    extra["vendor"] = redfish_vendor(j)
                    path = "/redfish/v1/"
                plan.append((service, path, extra, web))
        if not plan:
            plan = [(s, b, e, web) for s, b, e in detect_http(web)]
    if args.services:
        plan = [p for p in plan if p[0] in args.services]
    if not plan:
        return None
    rows, F = [], []
    kind = "supplied" if args.creds else "default"
    for service, base, extra, web in plan:
        label, sev, _ = SERVICES[service]
        creds = creds_for(service, args, extra)
        row = {"host": t.host, "port": t.port, "service": service, "tried": 0, "account": "", "result": "none", "detail": ""}
        if web is not None:
            row["url"] = "%s://%s:%d%s" % ("https" if web.tls else "http", t.host, t.port, base)
        if not creds:
            row.update(result="skipped", detail="no documented default for this vendor (e.g. HPE iLO ships a per-unit password)"
                       if service == "redfish" else "no credentials to try")
            rows.append(row)
            continue
        for n, (user, pw) in enumerate(creds):
            if n:
                time.sleep(args.delay)
            row["tried"] += 1
            try:
                res, detail = try_http(service, web, base, user, pw, extra) if web is not None else \
                    SOCKET_TRY[service](t.host, t.port, user, pw, args.timeout)
            except Unverified as e:
                res, detail = "unverified", str(e)
            except (OSError, ConnectionError, struct.error, ValueError, KeyError, IndexError, ssl.SSLError) as e:
                res, detail = "error", "%s" % (e.__class__.__name__ if not str(e) else str(e)[:80])
            shown = "%s:%s" % (user, mask(pw, args) if pw else "<empty>")
            if res in ("valid", "restricted"):
                row.update(account=shown, result=res, detail=detail)
                where = row.get("url", "%s:%d" % (t.host, t.port))
                if res == "valid":
                    F.append(core.Finding(t.host, t.port, "default-login-%s" % service, "%s accepts %s credentials %s" % (label, kind, shown),
                                          sev, "%s logs in %s with %s. That account gives %s.%s" % (
                                              where, shown, "a documented vendor default" if not args.creds else
                                              "a credential from the supplied list", WHY[service], (" " + detail) if detail else ""),
                                          {"service": service, "user": user, "password": mask(pw, args), "url": row.get("url", "")},
                                          "Change the password (and the user name where possible) at installation; restrict "
                                          "who can reach the interface."))
                else:
                    F.append(core.Finding(t.host, t.port, "default-login-%s-restricted" % service,
                                          "%s accepts %s credentials %s (limited role)" % (label, kind, shown), "medium",
                                          "%s: %s" % (where, detail), {"service": service, "user": user, "password": mask(pw, args)},
                                          "Change the password of every account that still has its default."))
                break
            if res in ("error", "unverified"):
                row.update(result=res, detail=detail)
                break  # never hammer a service that does not answer as expected
        rows.append(row)
    return rows, F


def mask(pw, args):
    return pw if not args.hide_passwords else (pw[:1] + "*" * (len(pw) - 1) if pw else "")


def load_hints(paths):
    """(host, port) -> [(panel, url)] from PanelHunter JSON."""
    out = {}
    for p in paths or []:
        try:
            with open(p, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError):
            continue
        for r in (doc.get("results", []) if isinstance(doc, dict) else doc):
            if isinstance(r, dict) and r.get("panel") and r.get("url") and r.get("host") and r.get("port"):
                out.setdefault((str(r["host"]), int(r["port"])), []).append((r["panel"], r["url"]))
    return out


def parse_creds(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\r\n")
            if line and not line.startswith("#") and ":" in line:
                u, p = line.split(":", 1)
                out.append((u, p))
    return out


def list_table():
    rows = []
    for k, (label, sev, creds) in SERVICES.items():
        rows.append("%-14s %-22s %-9s %s" % (k, label, sev, ", ".join("%s:%s" % (u, p or "<empty>") for u, p in creds)))
    rows.append("")
    rows.append("redfish vendor defaults: " + ", ".join("%s=%s" % (k, ",".join("%s:%s" % c for c in v) or "none")
                                                       for k, v in REDFISH_VENDOR.items()))
    return "\n".join(["%-14s %-22s %-9s %s" % ("SERVICE", "PRODUCT", "SEVERITY", "CREDENTIALS (tried in this order)")] + rows)


async def run(args) -> int:
    if args.list:
        print(list_table())
        return 0
    if not args.i_have_permission:
        sys.stderr.write("defaultlogin attempts real logins. Run it only on systems you are authorised to test, and pass "
                         "--i-have-permission to confirm.\n")
        return 2
    CONNECT_TIMEOUT[0] = args.connect_timeout
    args.creds = parse_creds(args.creds_file) if args.creds_file else None
    args._hints = load_hints(args.from_results)
    targets = core.build_targets(args, services=("http", "https", "http-alt", "https-alt", "http-proxy", "mysql", "postgresql",
                                                 "ms-sql-s", "mssql", "telnet"), ports=tuple(DEFAULT_PORTS))
    targets = core.with_ports(targets, args.ports or DEFAULT_PORTS)
    report = core.Report("defaultlogin", __version__, targets=len(targets))
    res = await core.run_all(targets, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "services")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("port", "PORT"), ("service", "SERVICE"), ("tried", "TRIED"), ("result", "RESULT"), ("account", "ACCOUNT"),
           ("detail", "DETAIL")]


def parser():
    p = core.base_parser("defaultlogin", "OPT-IN: try documented vendor default credentials (Tomcat, Jenkins, Grafana, Zabbix, "
                         "SonarQube, Nexus, RabbitMQ, ActiveMQ, Elasticsearch, BMC Redfish, MySQL, PostgreSQL, SQL Server, Telnet). "
                         "Needs --i-have-permission.", __version__,
                         epilog="examples:\n  defaultlogin --list\n  defaultlogin --from panels.json --i-have-permission\n"
                                "  defaultlogin 10.0.5.0/24 -p 3306,5432,1433 --i-have-permission --max-attempts 2")
    g = p.add_argument_group("options")
    g.add_argument("--i-have-permission", action="store_true", help="confirm you are authorised to attempt logins on the targets")
    g.add_argument("--list", action="store_true", help="print the built-in credential table and exit")
    g.add_argument("-p", "--ports", type=core.parse_ports, help="ports for targets without one (default: %s)" % ",".join(map(str, DEFAULT_PORTS)))
    g.add_argument("--services", type=lambda s: [x.strip() for x in s.split(",") if x.strip()],
                   help="only these services: " + ", ".join(SERVICES))
    g.add_argument("--max-attempts", type=int, default=3, help="most credentials tried per service (default 3)")
    g.add_argument("--delay", type=float, default=1.0, help="seconds between two attempts on the same service (default 1)")
    g.add_argument("--creds-file", metavar="FILE", help="user:password lines to try instead of the built-in defaults (still capped "
                   "by --max-attempts)")
    g.add_argument("--user", action="append", help="only credentials for this user name (repeatable)")
    g.add_argument("--hide-passwords", action="store_true", help="mask passwords in the output")
    g.add_argument("--connect-timeout", type=float, default=2.0, help="TCP connect timeout (default 2)")
    p.set_defaults(timeout=6.0, concurrency=16, no_targets_ok=lambda a: a.list)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
