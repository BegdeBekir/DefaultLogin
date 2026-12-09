import argparse
import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import threading

import fake_defaults as fd
import pytest

from defaultlogin import _core as core
from defaultlogin import cli


def args(**kw):
    a = argparse.Namespace(timeout=3.0, connect_timeout=2.0, creds=None, user=None, services=None, max_attempts=3, delay=0.0,
                           hide_passwords=False, _hints={})
    a.__dict__.update(kw)
    return a


def http(app_port, **kw):
    srv = fd.serve_http(0, "127.0.0.1", app_port=app_port)
    try:
        return cli.audit(core.Target("127.0.0.1", srv.server_address[1], "http"), args(**kw))
    finally:
        srv.shutdown()
        srv.server_close()


def tcp(fn):
    s = fd.serve_tcp(0, fn, "127.0.0.1")
    return s, s.getsockname()[1]


def checks(res):
    return {f.check: f for f in res[1]}


@pytest.mark.parametrize("app_port,service,account,sev", [
    (9180, "tomcat", "tomcat:s3cret", "critical"), (9181, "grafana", "admin:admin", "high"), (9182, "zabbix", "Admin:zabbix", "critical"),
    (9184, "jenkins", "admin:admin", "critical"), (9185, "sonarqube", "admin:admin", "high"), (9186, "nexus", "admin:admin123", "high"),
    (9187, "activemq", "admin:admin", "high"), (9188, "elasticsearch", "elastic:changeme", "critical"),
    (9189, "redfish", "root:calvin", "critical"),
])
def test_http_services(app_port, service, account, sev):
    res = http(app_port)
    row = res[0][0]
    assert row["service"] == service and row["result"] == "valid" and row["account"] == account
    f = checks(res)["default-login-%s" % service]
    assert f.severity == sev and "documented vendor default" in f.detail


def test_first_success_stops():
    fd.ATTEMPTS.pop(9180, None)
    res = http(9180)
    assert res[0][0]["tried"] == 1 and fd.ATTEMPTS[9180] == 1


def test_attempt_cap_and_no_valid():
    fd.ATTEMPTS.pop(9183, None)
    res = http(9183, max_attempts=1)
    assert res[0][0]["result"] == "none" and res[0][0]["tried"] == 1 and fd.ATTEMPTS[9183] == 1 and not res[1]


def test_hpe_redfish_is_skipped():
    res = http(9190)
    assert res[0][0]["result"] == "skipped" and res[0][0]["tried"] == 0


def test_user_filter_and_masking():
    res = http(9180, user=["tomcat"], hide_passwords=True)
    assert res[0][0]["account"] == "tomcat:s*****"
    assert http(9180, user=["admin"])[0][0]["result"] == "none"


def test_creds_file_wording(tmp_path):
    p = tmp_path / "c.txt"
    p.write_text("# own list\nnobody:x\ntomcat:s3cret\n")
    res = http(9180, creds=cli.parse_creds(str(p)))
    f = checks(res)["default-login-tomcat"]
    assert "supplied" in f.title and "supplied list" in f.detail and res[0][0]["tried"] == 2


def test_services_filter():
    assert http(9180, services=["mysql"]) is None


def test_panel_hints_skip_detection():
    srv = fd.serve_http(0, "127.0.0.1", app_port=9182)
    port = srv.server_address[1]
    try:
        hints = {("127.0.0.1", port): [("Zabbix", "http://127.0.0.1:%d/zabbix/" % port)]}
        res = cli.audit(core.Target("127.0.0.1", port, "http"), args(_hints=hints))
    finally:
        srv.shutdown()
        srv.server_close()
    assert res[0][0]["service"] == "zabbix" and res[0][0]["result"] == "valid"


def test_load_hints(tmp_path):
    p = tmp_path / "panels.json"
    p.write_text(json.dumps({"results": [{"host": "10.0.0.5", "port": 443, "panel": "Dell iDRAC", "url": "https://10.0.0.5:443/"},
                                         {"host": "10.0.0.6", "port": 80, "url": "http://10.0.0.6/"}]}))
    assert cli.load_hints([str(p)]) == {("10.0.0.5", 443): [("Dell iDRAC", "https://10.0.0.5:443/")]}


def test_telnet_sniffed_and_valid():
    s, port = tcp(fd.telnet_session)
    try:
        assert cli.sniff("127.0.0.1", port, 3.0) == "telnet"
        res = cli.audit(core.Target("127.0.0.1", port), args())
    finally:
        s.close()
    assert res[0][0]["result"] == "valid" and "sw-core-01#" in res[0][0]["detail"]
    assert checks(res)["default-login-telnet"].severity == "high"


def test_telnet_wrong_password():
    s, port = tcp(lambda c: fd.telnet_session(c, valid=("x", "y")))
    try:
        assert cli.try_telnet("127.0.0.1", port, "admin", "admin", 3.0)[0] == "invalid"
    finally:
        s.close()


def test_mssql_plain():
    s, port = tcp(lambda c: fd.mssql_session(c, ("sa", ""), 2, None, 0))
    try:
        assert cli.try_mssql("127.0.0.1", port, "sa", "", 3.0) == ("valid", "")
        assert cli.try_mssql("127.0.0.1", port, "sa", "sa", 3.0) == ("invalid", "")
    finally:
        s.close()


def test_login7_roundtrip():
    pkt = cli.login7("sa", "P@ss w0rd!", "sql01")
    assert pkt[0] == 0x10 and struct.unpack("<I", pkt[8:12])[0] == len(pkt) - 8
    assert fd.decode_login(pkt[8:]) == ("sa", "P@ss w0rd!")


# --- MySQL fake ----------------------------------------------------------------------------------------------------------
def mysql_server(password, plugin="mysql_native_password", switch=False):
    salt = os.urandom(20).replace(b"\x00", b"\x01")

    def pkt(seq, body):
        return len(body).to_bytes(3, "little") + bytes([seq]) + body

    def session(c):
        try:
            g = b"\x0a5.7.44\x00" + struct.pack("<I", 7) + salt[:8] + b"\x00" + struct.pack("<H", 0xF7FF) + b"\x21" \
                + struct.pack("<H", 2) + struct.pack("<H", 0x81FF) + bytes([21]) + b"\x00" * 10 + salt[8:] + b"\x00" + plugin.encode() + b"\x00"
            c.sendall(pkt(0, g))
            hdr = c.recv(4)
            body = c.recv(int.from_bytes(hdr[:3], "little"))
            user_end = body.index(b"\x00", 32)
            ln = body[user_end + 1]
            auth = body[user_end + 2:user_end + 2 + ln]
            s2 = salt
            if switch:
                s2 = os.urandom(20).replace(b"\x00", b"\x01")
                c.sendall(pkt(2, b"\xfemysql_native_password\x00" + s2 + b"\x00"))
                hdr = c.recv(4)
                auth = c.recv(int.from_bytes(hdr[:3], "little"))
            ok = auth == cli.mysql_scramble("mysql_native_password", password, s2)
            c.sendall(pkt(2, b"\x00\x00\x00\x02\x00\x00\x00") if ok else pkt(2, b"\xff\x15\x04#28000Access denied for user"))
        except (OSError, ValueError, IndexError):
            pass
        finally:
            c.close()
    return tcp(session)


def test_mysql_native():
    s, port = mysql_server("root")
    try:
        assert cli.sniff("127.0.0.1", port, 3.0) == "mysql"
        assert cli.try_mysql("127.0.0.1", port, "root", "root", 3.0) == ("valid", "")
        assert cli.try_mysql("127.0.0.1", port, "root", "", 3.0) == ("invalid", "")
    finally:
        s.close()


def test_mysql_auth_switch():
    s, port = mysql_server("mysql", plugin="caching_sha2_password", switch=True)
    try:
        assert cli.try_mysql("127.0.0.1", port, "root", "mysql", 3.0) == ("valid", "")
    finally:
        s.close()


# --- PostgreSQL fake (SCRAM-SHA-256 and md5) ------------------------------------------------------------------------------
def pg_server(password, method="scram"):
    def send(c, t, payload):
        c.sendall(t + struct.pack(">i", len(payload) + 4) + payload)

    def read(c):
        t = c.recv(1)
        n = struct.unpack(">i", c.recv(4))[0]
        b = b""
        while len(b) < n - 4:
            b += c.recv(n - 4 - len(b))
        return t, b

    def session(c):
        try:
            n = struct.unpack(">i", c.recv(4))[0]
            c.recv(n - 4)
            ok = False
            if method == "md5":
                salt = b"\x01\x02\x03\x04"
                send(c, b"R", struct.pack(">i", 5) + salt)
                _, b = read(c)
                inner = hashlib.md5(password.encode() + b"postgres").hexdigest()
                ok = b.rstrip(b"\x00") == b"md5" + hashlib.md5(inner.encode() + salt).hexdigest().encode()
            else:
                send(c, b"R", struct.pack(">i", 10) + b"SCRAM-SHA-256\x00\x00")
                _, b = read(c)
                mech_end = b.index(b"\x00")
                first = b[mech_end + 5:].decode()
                bare = first[3:]
                cnonce = dict(x.split("=", 1) for x in bare.split(","))["r"]
                salt, it = os.urandom(16), 4096
                snonce = cnonce + base64.b64encode(os.urandom(18)).decode()
                server_first = "r=%s,s=%s,i=%d" % (snonce, base64.b64encode(salt).decode(), it)
                send(c, b"R", struct.pack(">i", 11) + server_first.encode())
                _, b = read(c)
                final = b.decode()
                without, proof = final.rsplit(",p=", 1)
                salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, it)
                ck = hmac.new(salted, b"Client Key", "sha256").digest()
                sig = hmac.new(hashlib.sha256(ck).digest(), ",".join((bare, server_first, without)).encode(), "sha256").digest()
                ok = base64.b64decode(proof) == cli.xor(ck, sig)
                if ok:
                    send(c, b"R", struct.pack(">i", 12) + b"v=xyz")
            if ok:
                send(c, b"R", struct.pack(">i", 0))
                c.recv(5)
            else:
                send(c, b"E", b"SFATAL\x00C28P01\x00Mpassword authentication failed for user \"postgres\"\x00\x00")
        except (OSError, struct.error, ValueError):
            pass
        finally:
            c.close()
    return tcp(session)


@pytest.mark.parametrize("method", ["scram", "md5"])
def test_postgresql(method):
    s, port = pg_server("postgres", method)
    try:
        assert cli.try_postgresql("127.0.0.1", port, "postgres", "postgres", 3.0) == ("valid", "")
        assert cli.try_postgresql("127.0.0.1", port, "postgres", "nope", 3.0) == ("invalid", "")
    finally:
        s.close()


def test_postgresql_trust_is_reported_as_such():
    def session(c):
        c.recv(1024)
        c.sendall(b"R" + struct.pack(">ii", 8, 0))
        c.recv(5)
        c.close()
    s, port = tcp(session)
    try:
        res, detail = cli.try_postgresql("127.0.0.1", port, "postgres", "postgres", 3.0)
    finally:
        s.close()
    assert res == "valid" and "trust" in detail


def test_permission_required(capsys):
    assert cli.main(["127.0.0.1", "-q"]) == 2
    assert "--i-have-permission" in capsys.readouterr().err


def test_list_needs_no_target(capsys):
    assert cli.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "tomcat:s3cret" in out and "hpe=none" in out


def test_closed_port_gives_nothing():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert cli.audit(core.Target("127.0.0.1", port), args()) is None


def test_redfish_vendor():
    assert cli.redfish_vendor({"Vendor": "Dell"}) == "dell"
    assert cli.redfish_vendor({"Oem": {"Supermicro": {}}}) == "supermicro"
    a = args()
    assert cli.creds_for("redfish", a, {"vendor": "supermicro"}) == [("ADMIN", "ADMIN")]
    assert cli.creds_for("redfish", a, {"vendor": "hpe"}) == []
    assert len(cli.creds_for("redfish", a, {"vendor": "unknownco"})) == 3  # capped by --max-attempts


# --- final pass: Redis AUTH, FTP accounts, quick sniff of silent ports -----------------------------------------------------
CRLF = bytes([13, 10])


def quiet(h):
    def run(c):
        try:
            h(c)
        except OSError:
            pass                                          # the sniff hangs up early
    return run


def redis_server(password="foobared"):
    def h(c):
        f = c.makefile("rb")
        while True:
            line = f.readline()
            if not line:
                return
            if line.startswith(b"PING"):
                c.sendall(b"-NOAUTH Authentication required." + CRLF)
            elif line.startswith(b"*"):
                n = int(line[1:])
                parts = []
                for _ in range(n):
                    f.readline()
                    parts.append(f.readline().rstrip(CRLF))
                if parts[0].upper() == b"AUTH":
                    ok = parts[-1].decode() == password
                    c.sendall((b"+OK" if ok else b"-WRONGPASS invalid username-password pair or user is disabled.") + CRLF)
    return quiet(h)


def ftp_server(user="ftp", password="ftp"):
    def h(c):
        c.sendall(b"220 (vsFTPd 3.0.3)" + CRLF)
        f = c.makefile("rb")
        u = None
        while True:
            line = f.readline()
            if not line:
                return
            cmd, _, arg = line.strip().decode().partition(" ")
            if cmd == "USER":
                u = arg
                c.sendall(b"331 Please specify the password." + CRLF)
            elif cmd == "PASS":
                c.sendall((b"230 Login successful." if (u, arg) == (user, password) else b"530 Login incorrect.") + CRLF)
            elif cmd == "QUIT":
                c.sendall(b"221 Goodbye." + CRLF)
                return
            else:
                c.sendall(b"500 ?" + CRLF)
    return quiet(h)


def test_redis_default_password_sniffed():
    s, port = tcp(redis_server())
    try:
        assert cli.sniff("127.0.0.1", port, 3.0) == "redis"
        res = cli.audit(core.Target("127.0.0.1", port), args())
        row = res[0][0]
        assert row["service"] == "redis" and row["result"] == "valid" and row["account"] == ":foobared"
        assert any(f.severity == "critical" for f in res[1])
    finally:
        s.close()


def test_ftp_account():
    s, port = tcp(ftp_server(user="admin", password="admin"))
    try:
        assert cli.sniff("127.0.0.1", port, 3.0) == "ftp"
        res = cli.audit(core.Target("127.0.0.1", port), args())
        assert res[1] and res[1][0].severity == "high" and "admin" in res[0][0]["account"]
    finally:
        s.close()
    s, port = tcp(ftp_server(user="x", password="y"))
    try:
        res = cli.audit(core.Target("127.0.0.1", port), args())
        assert res is None or res[1] == []
    finally:
        s.close()
