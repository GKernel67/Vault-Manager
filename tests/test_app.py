"""Run with: python -m unittest discover tests

Starts a throwaway in-memory Vault on a free port. It never contacts a real one.
Needs the `vault` program on the PATH; the policy tests run without it.
"""
import base64
import contextlib
import http.client
import http.server
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import activity
import commands
import policy_hcl as hcl
import server as app
import vault_api as api

VAULT = shutil.which("vault")
ROOT = "dev-root"


class PolicyText(unittest.TestCase):
    TEXT = '''# my notes, keep me
path "local/pc/data/a" { capabilities = ["read"] }   # trailing
path "local/pc/data/b" {
  capabilities = ["read"]
}

path "local/*" { # wild
  capabilities = ["list",]
}
path "local/pc/data/c" {
  capabilities = ["update"]
  allowed_parameters = { "x" = ["}", "#"] }
}
'''

    def test_edit_touches_only_what_was_asked(self):
        out = hcl.edit(self.TEXT, {"local/pc/data/a": "write", "local/pc/data/new": "read"})
        self.assertIn("# my notes, keep me", out)
        self.assertIn('path "local/*" { # wild\n  capabilities = ["list",]\n}', out)
        self.assertIn('allowed_parameters = { "x" = ["}", "#"] }', out)
        self.assertNotIn("data/b", out)
        rules = {r.path: r.caps for r in hcl.parse(out).rules}
        self.assertEqual(set(rules["local/pc/data/a"]), {"create", "read", "update", "patch"})
        self.assertEqual(rules["local/pc/data/new"], ["read"])

    def test_no_change_is_byte_for_byte(self):
        self.assertEqual(hcl.edit(self.TEXT, {"local/pc/data/a": "read", "local/pc/data/b": "read"}), self.TEXT)

    def test_hand_written_rule_on_same_path_is_refused(self):
        with self.assertRaises(hcl.PolicyError):
            hcl.edit(self.TEXT, {"local/pc/data/c": "read"})

    def test_unusual_syntax_is_left_to_the_text_editor(self):
        for text in ('path "a" {', 'foo { }', 'path "a" { capabilities = ["read"] } }', '/* x'):
            self.assertFalse(hcl.parse(text).editable, text)
            with self.assertRaises(hcl.PolicyError):
                hcl.edit(text, {})

    def test_injection_through_a_path_is_refused_or_quoted(self):
        for bad in ("a/data/*", "a/+/b", "a/{{x}}", "a/${x}", "a\nb"):
            with self.assertRaises(hcl.PolicyError):
                hcl.edit("", {bad: "read"})
        out = hcl.edit("", {'a/data/x" { capabilities = ["sudo"] } path "z': "read"})
        self.assertEqual(len(hcl.parse(out).rules), 1)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(VAULT, "the vault program isn't installed")
class WithVault(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.TemporaryDirectory()
        cls.addr = "http://127.0.0.1:%d" % free_port()
        cls.env = {"PATH": os.environ["PATH"], "HOME": cls.home.name, "VAULT_ADDR": cls.addr, "VAULT_TOKEN": ROOT}
        cls.proc = subprocess.Popen(
            [VAULT, "server", "-dev", "-dev-no-store-token", "-dev-root-token-id=" + ROOT,
             "-dev-listen-address=" + cls.addr[7:]], env=cls.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.root = api.Vault(cls.addr, ROOT)
        for _ in range(100):
            try:
                cls.root.req("GET", "secret/config")
                break
            except api.VaultError:
                time.sleep(0.1)
        cls.seen = []
        cls.web = app.Server(0, cls.addr, on_request=lambda m, p: cls.seen.append((m, p)))
        threading.Thread(target=cls.web.serve_forever, daemon=True).start()
        api.add_server(cls.root, "local", "pc")

    @classmethod
    def tearDownClass(cls):
        cls.web.shutdown()
        cls.web.server_close()
        cls.proc.terminate()
        cls.proc.wait()
        cls.home.cleanup()

    # -- helpers
    def call(self, path, body=None, sid="", **headers):
        port = self.web.server_port
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        hd = {"X-Session": sid}
        if body is not None:
            hd.update({"Content-Type": "application/json", "Origin": "http://127.0.0.1:%d" % port})
        hd.update({k.replace("_", "-"): v for k, v in headers.items()})
        c.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body),
                  {k: v for k, v in hd.items() if v is not None})
        r = c.getresponse()
        raw = r.read()
        c.close()
        return r.status, json.loads(raw) if r.getheader("Content-Type") == "application/json" else raw

    def login(self, token=ROOT):
        status, out = self.call("/api/login", {"token": token})
        self.assertEqual(status, 200, out)
        return out["session"]

    def ok(self, sid, url, /, **body):
        status, out = self.call(url, body, sid)
        self.assertEqual(status, 200, out)
        return out

    def find(self, sid, location):
        _, data = self.call("/api/data", sid=sid)
        return next(s for m in data["servers"] for s in m["secrets"] if s["location"] == location)

    def token_for(self, sid, name, grants):
        text = self.ok(sid, "/api/policy/preview", text="", grants=grants)["text"]
        self.ok(sid, "/api/policy/save", name=name, text=text)
        return self.ok(sid, "/api/token/create", policies=[name], ttl="1h", name=name)["token"]

    def cli(self, script, stdin=""):
        r = subprocess.run(["bash", "-c", script], env=self.env, input=stdin.encode(), capture_output=True, cwd=self.home.name)
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        return r.stdout

    # -- the local web server
    def test_other_sites_are_refused(self):
        body = {"token": ROOT}
        self.assertEqual(self.call("/api/login", body, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.call("/api/login", body, Origin=None)[0], 403)
        self.assertEqual(self.call("/api/login", body, Host="evil.example")[0], 403)
        self.assertEqual(self.call("/", Host="evil.example")[0], 403)
        self.assertEqual(self.call("/api/login", body, Content_Type="text/plain")[0], 415)

    def test_needs_a_valid_token_and_session(self):
        self.assertEqual(self.call("/api/data")[0], 401)
        self.assertEqual(self.call("/api/secret/delete", {"mount": "local/pc/", "path": "x"})[0], 401)
        self.assertEqual(self.call("/api/login", {"token": "hvs.wrong"})[0], 403)

    def test_only_known_files_are_served(self):
        for path in ("/../server.py", "/server.py", "/Info.xlsx", "/%2e%2e/server.py"):
            self.assertEqual(self.call(path)[0], 404)

    def test_starting_twice_and_a_taken_port(self):
        port = self.web.server_port
        # the same app is there: reuse it, unless it's for another Vault
        self.assertEqual(app.open_server([port], self.addr), (None, port))
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(OSError):
            app.open_server([port], "http://127.0.0.1:1")
        # another program is there: move on to the next port
        with socket.socket() as other:
            other.bind(("127.0.0.1", 0))
            other.listen()
            threading.Thread(target=lambda: other.accept()[0].close(), daemon=True).start()
            with contextlib.redirect_stdout(io.StringIO()):
                server, running = app.open_server([other.getsockname()[1], 0], self.addr)
        self.assertIsNone(running)
        server.server_close()

    def test_an_updated_app_replaces_the_older_copy(self):
        port = self.web.server_port
        self.assertEqual(self.call("/api/status")[1]["outdated"], False)
        self.assertEqual(self.call("/api/stop", {})[0], 409)  # up to date, so it keeps running
        self.assertEqual(self.call("/api/stop", {}, Origin="http://evil.example")[0], 403)
        with tempfile.TemporaryDirectory() as home:
            for f in Path(app.__file__).parent.glob("*.py"):
                shutil.copy(f, home)
            shutil.copytree(Path(app.__file__).parent / "static", home + "/static")
            port = free_port()
            start = lambda: subprocess.Popen([sys.executable, "-B", "server.py", "--port", str(port), "--vault-addr", self.addr],
                                             cwd=home, stdout=subprocess.PIPE, text=True)
            old = start()
            try:
                self.assertIn("Vault Manager is at", old.stdout.readline())
                again = start()  # nothing changed: it points at the running copy
                self.assertIn("already running", again.communicate(timeout=20)[0])
                self.assertIsNone(old.poll())
                with open(home + "/commands.py", "a") as f:
                    f.write("# updated\n")
                new = start()
                try:
                    self.assertIn("Replaced the older copy", new.stdout.readline())
                    self.assertIn("took over", old.communicate(timeout=20)[0])
                    self.assertEqual(old.returncode, 0)
                    self.assertFalse(app._ask(port, "GET", "/api/status")["outdated"])
                finally:
                    new.terminate()
                    new.communicate(timeout=20)
            finally:
                if old.poll() is None:
                    old.terminate()
                    old.communicate(timeout=20)

    def test_a_copy_too_old_to_stop_is_left_alone(self):
        class Old(app.Handler):  # the version before this one: no build number, no way to stop it
            def do_GET(self):
                self._send(200, json.dumps({"addr": self.server.vault_addr}).encode())
            def do_POST(self):
                self._send(404, {"error": "Not found"})
        old = app.ThreadingHTTPServer(("127.0.0.1", 0), Old)
        old.vault_addr = self.addr
        threading.Thread(target=old.serve_forever, daemon=True).start()
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            server, running = app.open_server([old.server_port, 0], self.addr)
        self.assertIsNone(running)
        self.assertNotEqual(server.server_port, old.server_port)
        self.assertIn("older copy is still running", said.getvalue())
        server.server_close()
        old.shutdown()
        old.server_close()

    def test_idle_session_is_dropped(self):
        s = app.Sessions(0.05)
        sid = s.add("vault")
        self.assertEqual(s.get(sid), "vault")
        time.sleep(0.1)
        self.assertIsNone(s.get(sid))
        self.assertEqual(s._items, {})

    def test_choosing_the_vault_port(self):
        here = int(self.addr.rsplit(":", 1)[1])
        status, out = self.call("/api/check", {"port": here})
        self.assertEqual((status, out["ok"], out["state"], out["vault"]), (200, True, "ready", self.addr))
        self.assertEqual(self.call("/api/check", {"port": free_port()})[1]["state"], "down")
        for bad in (0, 65536, -1, "8200", "8200@evil.example", 8200.5, True, [1]):
            self.assertEqual(self.call("/api/check", {"port": bad})[0], 400, bad)
        self.assertEqual(self.call("/api/check", {"port": here}, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.call("/api/login", {"token": ROOT, "port": here})[0], 200)

        # a program that isn't Vault is recognised, and never gets to see the token
        seen = []

        class Other(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, str(self.headers)))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"[1]" if len(seen) % 2 else b"<html>hello</html>")
            log_message = lambda *a: None
        other = app.ThreadingHTTPServer(("127.0.0.1", 0), Other)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        try:
            self.assertEqual(self.call("/api/check", {"port": other.server_port})[1]["state"], "other")
            for _ in range(2):
                status, out = self.call("/api/login", {"token": "hvs.fake-for-test", "port": other.server_port})
                self.assertEqual(status, 503)
                self.assertIn("isn't Vault", out["error"])
            self.assertNotIn("fake-for-test", str(seen))
            self.assertEqual({path for path, _ in seen}, {"/v1/sys/seal-status"})
        finally:
            other.shutdown()
            other.server_close()

    def test_a_new_and_a_sealed_vault_are_only_reported(self):
        port = free_port()
        addr = "http://127.0.0.1:%d" % port
        config = Path(self.home.name) / "real.hcl"
        config.write_text('storage "inmem" {}\ndisable_mlock = true\nlistener "tcp" {\n  address = "127.0.0.1:%d"\n  tls_disable = 1\n}\n' % port)
        proc = subprocess.Popen([VAULT, "server", "-config=%s" % config], env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        check = lambda: self.call("/api/check", {"port": port})[1]
        real = api.Vault(addr)
        try:
            for _ in range(100):
                if check()["state"] != "down":
                    break
                time.sleep(0.1)
            self.assertEqual((check()["state"], check()["ok"]), ("new", False))
            made = real.req("PUT", "sys/init", {"secret_shares": 3, "secret_threshold": 2}, token=False)
            self.seen.clear()
            out = check()
            self.assertEqual((out["state"], out["entered"], out["needed"]), ("sealed", 0, 2))
            self.assertEqual(self.call("/api/login", {"token": made["root_token"], "port": port})[0], 503)
            for path in ("/api/unseal", "/api/init", "/api/seal"):
                self.assertEqual(self.call(path, {"port": port, "key": made["keys"][0]})[0], 404)
            unseal = lambda key: subprocess.run([VAULT, "operator", "unseal", key], env={**self.env, "VAULT_ADDR": addr}, check=True, capture_output=True)
            unseal(made["keys"][0])
            self.assertEqual((check()["state"], check()["entered"]), ("sealed", 1))
            unseal(made["keys"][1])
            self.assertTrue(check()["ok"])
            # the session belongs to the Vault it was opened for
            sid = self.call("/api/login", {"token": made["root_token"], "port": port})[1]["session"]
            self.assertEqual(self.call("/api/data", sid=sid)[1]["addr"], addr)
            self.assertEqual(self.call("/api/data", sid=self.login())[1]["addr"], self.addr)
            self.assertEqual({p for _, p in self.seen if "seal" in p or "init" in p}, {"sys/seal-status"})
        finally:
            proc.terminate()
            proc.wait()

    def test_loading_every_screen_changes_nothing(self):
        self.seen.clear()
        sid = self.login()
        for path in ("/api/me", "/api/data", "/api/tokens", "/api/activity"):
            self.assertEqual(self.call(path, sid=sid)[0], 200)
        writes = {(m, p) for m, p in self.seen if m not in ("GET", "LIST")}
        self.assertLessEqual(writes, {("POST", "auth/token/lookup-accessor")})
        self.assertFalse([p for _, p in self.seen if "/data/" in p], "values were read while loading")

    # -- secrets
    def test_changing_one_field_keeps_the_other(self):
        sid, at = self.login(), {"mount": "local/pc/", "path": "signing-key"}
        self.ok(sid, "/api/secret/put", **at, fields={"key": {"value": "one"}, "password": {"value": "pw"}}, note="hello")
        self.ok(sid, "/api/secret/put", **at, version=1, fields={"key": {"value": "two"}})
        self.assertEqual(self.ok(sid, "/api/secret/get", **at, field="password")["value"], "pw")
        self.assertEqual(self.ok(sid, "/api/secret/get", **at, field="key")["value"], "two")
        s = self.find(sid, "local/pc/signing-key")
        self.assertEqual((s["note"], s["version"], [f["name"] for f in s["fields"]]), ("hello", 2, ["key", "password"]))
        # stale page, and creating over the top
        self.assertEqual(self.call("/api/secret/put", {**at, "version": 1, "fields": {"key": {"value": "x"}}}, sid)[0], 409)
        self.assertEqual(self.call("/api/secret/put", {**at, "fields": {"key": {"value": "x"}}}, sid)[0], 409)
        self.ok(sid, "/api/secret/remove-field", **at, field="password", version=2)
        self.assertEqual(self.call("/api/secret/remove-field", {**at, "field": "key", "version": 3}, sid)[0], 400)

    def test_rename_a_field(self):
        sid, at = self.login(), {"mount": "local/pc/", "path": "ren"}
        raw = base64.b64encode(bytes(range(256))).decode()
        self.ok(sid, "/api/secret/put", **at, fields={"key": {"file": raw, "source": "$HOME/a.jks"}, "password": {"value": "p\u00e9 \n"}}, note="keep")
        # values made elsewhere needn't be text
        odd = {"n": 12345678901234567890, "deep": {"empty": None, "list": [1, None]}, "nothing": None}
        self.root.req("PATCH", "local/pc/data/ren", {"data": {"x": 1}})
        data = self.root.req("GET", "local/pc/data/ren")["data"]["data"]
        data.pop("x")
        self.root.req("POST", "local/pc/data/ren", {"data": {**data, "odd": odd}})
        before = self.root.req("GET", "local/pc/data/ren")["data"]["data"]  # Vault itself rounds very long numbers
        out = self.ok(sid, "/api/secret/rename-field", **at, field="key", name="keystore", version=3)
        self.assertEqual((out["version"], out["warning"]), (4, ""))
        self.assertNotIn("p\u00e9", json.dumps(out, ensure_ascii=False))
        after = self.root.req("GET", "local/pc/data/ren")["data"]
        self.assertEqual(after["data"], {"keystore": raw, "password": "p\u00e9 \n", "odd": before["odd"]})
        self.assertEqual(after["metadata"]["custom_metadata"], {"vm_note": "keep", "vm_enc_keystore": "base64", "vm_src_keystore": "$HOME/a.jks"})
        f = next(f for f in self.find(sid, "local/pc/ren")["fields"] if f["name"] == "keystore")
        self.assertEqual((f["source"], f["binary"]), ("$HOME/a.jks", True))
        self.assertIn("keystore=", f["commands"]["powershell"]["put"])
        for name, version, status in (("password", 4, 400), ("keystore", 4, 400), ("a b", 4, 400), ("", 4, 400), ("ok", 3, 409)):
            self.assertEqual(self.call("/api/secret/rename-field", {**at, "field": "keystore", "name": name, "version": version}, sid)[0], status, name)
        self.assertEqual(self.call("/api/secret/rename-field", {**at, "field": "gone", "name": "ok", "version": 4}, sid)[0], 409)
        # the marker of a field that used to have the new name doesn't stick to it
        self.root.req("PATCH", "local/pc/metadata/ren", {"custom_metadata": {"vm_enc_pw": "base64"}})
        self.ok(sid, "/api/secret/rename-field", **at, field="password", name="pw", version=4)
        self.assertEqual(self.ok(sid, "/api/secret/get", **at, field="pw"), {"value": "p\u00e9 \n", "binary": False})
        self.assertEqual(self.root.req("GET", "local/pc/data/ren")["data"]["metadata"]["version"], 5)
        reader = self.login(self.token_for(sid, "ren-read", {"local/pc/ren": "read"}))
        self.assertEqual(self.call("/api/secret/rename-field", {**at, "field": "pw", "name": "x", "version": 5}, reader)[0], 403)

    def test_files_come_back_exactly(self):
        sid = self.login()
        for name, raw, binary in (("bin", bytes(range(256)), True), ("nul", b"a\x00b", True), ("text", "é\r\nkey\n".encode(), False)):
            at = {"mount": "local/pc/", "path": "files/" + name}
            self.ok(sid, "/api/secret/put", **at, fields={"key": {"file": base64.b64encode(raw).decode()}})
            out = self.ok(sid, "/api/secret/get", **at, field="key")
            self.assertEqual(out["binary"], binary)
            self.assertEqual(base64.b64decode(out["value"]) if binary else out["value"].encode(), raw)
        # replacing a binary file with text clears the marker
        self.ok(sid, "/api/secret/put", mount="local/pc/", path="files/bin", version=1, fields={"key": {"value": "plain"}})
        self.assertFalse(self.ok(sid, "/api/secret/get", mount="local/pc/", path="files/bin", field="key")["binary"])

    def test_delete_and_restore(self):
        sid, at = self.login(), {"mount": "local/pc/", "path": "gone"}
        self.ok(sid, "/api/secret/put", **at, fields={"key": {"value": "v"}})
        self.ok(sid, "/api/secret/delete", **at)
        self.assertTrue(self.find(sid, "local/pc/gone")["deleted"])
        self.ok(sid, "/api/secret/undelete", **at, version=1)
        self.assertEqual(self.ok(sid, "/api/secret/get", **at, field="key")["value"], "v")

    def test_bad_names_are_refused(self):
        sid = self.login()
        for path in ("", "/a", "a/", "a//b", "../x", "a/./b", "a*", "a\nb"):
            self.assertEqual(self.call("/api/secret/put", {"mount": "local/pc/", "path": path, "fields": {"key": {"value": "v"}}}, sid)[0], 400, path)

    def test_bash_commands_really_work(self):
        sid = self.login()
        home = Path(self.home.name)
        (home / ".ssh").mkdir(exist_ok=True)
        (home / ".ssh" / "id_test").write_text("KEY\n")
        (home / "my $x `file`'s").write_text("ODD\n")
        (home / "store.jks").write_bytes(bytes(range(256)))
        cases = [("cmd/plain", "$HOME/.ssh/id_test", False, "", b"KEY\n"), ("cmd/tilde", "~/.ssh/id_test", False, "", b"KEY\n"),
                 ("cmd/odd name", "$HOME/my $x `file`'s", False, "", b"ODD\n"), ("cmd/typed", "", False, "p w$1\n", b"p w$1"),
                 ("cmd/bin", "$HOME/store.jks", True, "", bytes(range(256)))]
        for path, source, binary, stdin, want in cases:
            c = commands.build("local/pc/" + path, "key", True, source, binary)["bash"]
            self.cli(c["put"], stdin)
            got = self.cli(c["get"])
            self.assertEqual((home / "store.jks").read_bytes() if binary else got, want, c)
        # with a second field the command must not wipe the first
        self.cli(commands.build("local/pc/cmd/plain", "password", False, "", False)["bash"]["put"], "pw\n")
        self.assertEqual([f["name"] for f in self.find(sid, "local/pc/cmd/plain")["fields"]], ["key", "password"])

    # -- policies and tokens
    def test_read_token_reads_but_cannot_write(self):
        sid = self.login()
        for n in ("p1", "p2"):
            self.ok(sid, "/api/secret/put", mount="local/pc/", path=n, fields={"key": {"value": n}})
        reader = self.login(self.token_for(sid, "reader", {"local/pc/p1": "read"}))
        at = {"mount": "local/pc/", "path": "p1"}
        self.assertEqual(self.ok(reader, "/api/secret/get", **at, field="key")["value"], "p1")
        self.assertEqual(self.call("/api/secret/put", {**at, "version": 1, "fields": {"key": {"value": "x"}}}, reader)[0], 403)
        self.assertEqual(self.call("/api/secret/delete", at, reader)[0], 403)
        self.assertEqual(self.call("/api/secret/get", {"mount": "local/pc/", "path": "p2", "field": "key"}, reader)[0], 403)
        self.assertEqual(self.call("/api/policy/save", {"name": "x", "text": 'path "*" { capabilities = ["sudo"] }'}, reader)[0], 403)

        token = self.token_for(sid, "writer", {"local/pc/p1": "write"})
        api.Vault(self.addr, token).req("PATCH", "local/pc/data/p1", {"data": {"key": "new"}})
        self.assertEqual(self.ok(sid, "/api/secret/get", **at, field="key")["value"], "new")

    def test_policy_editing(self):
        sid = self.login()
        self.ok(sid, "/api/secret/put", mount="local/pc/", path="e1", fields={"key": {"value": "v"}})
        old = '# mine\npath "local/pc/data/e1" { capabilities = ["read"] }\npath "sys/health" { capabilities = ["read"] }\n'
        self.ok(sid, "/api/policy/save", name="edit-me", text=old)
        _, data = self.call("/api/data", sid=sid)
        p = next(p for p in data["policies"] if p["name"] == "edit-me")
        self.assertEqual([(g["location"], g["level"], g["exists"]) for g in p["grants"]], [("local/pc/e1", "read", True)])
        self.assertEqual([r["path"] for r in p["other"]], ["sys/health"])
        self.assertEqual(p["covers"], {"local/pc/e1": ["read"]})
        new = self.ok(sid, "/api/policy/preview", text=p["text"], grants={"local/pc/e1": "write"})["text"]
        self.assertEqual(self.call("/api/policy/save", {"name": "edit-me", "text": new}, sid)[0], 409)  # exists
        self.assertEqual(self.call("/api/policy/save", {"name": "edit-me", "text": new, "expected": "stale"}, sid)[0], 409)
        self.ok(sid, "/api/policy/save", name="edit-me", text=new, expected=old)
        self.assertEqual(self.call("/api/policy/save", {"name": "edit-me", "text": "path {", "expected": new}, sid)[0], 400)
        for name in ("root", "default", "../x", "a/b"):
            self.assertEqual(self.call("/api/policy/save", {"name": name, "text": new}, sid)[0], 400, name)
        self.ok(sid, "/api/policy/delete", name="edit-me", expected=new)

    def test_coverage_matches_what_vault_enforces(self):
        sid = self.login()
        names = ("cov/a", "cov/ab", "cov/deep/x", "cov/deep/y")
        for n in names:
            self.ok(sid, "/api/secret/put", mount="local/pc/", path=n, fields={"key": {"value": "v"}})
        rules = (("local/pc/data/cov/*", "read"), ("local/pc/data/cov/ab", "deny"), ("local/pc/data/+/deep/x", "update"),
                 ("local/+/data/cov/deep/*", "delete"), ("local/pc/data/cov/deep/y", "list"))
        for skip in range(-1, len(rules)):
            text = "\n".join('path "%s" { capabilities = ["%s"] }' % r for i, r in enumerate(rules) if i != skip)
            self.root.req("PUT", "sys/policies/acl/cov", {"policy": text})
            token = self.root.req("POST", "auth/token/create", {"policies": ["cov"]})["auth"]["client_token"]
            for n in names:
                path = "local/pc/data/" + n
                real = self.root.req("POST", "sys/capabilities", {"token": token, "paths": [path]})["data"][path]
                mine = hcl.capabilities(hcl.parse(text), path)
                self.assertEqual(mine, [] if real == ["deny"] else sorted(real), (skip, n))

    def test_tokens(self):
        sid = self.login()
        self.root.req("PUT", "sys/policies/acl/tok", {"policy": 'path "local/pc/data/x" { capabilities = ["read"] }'})
        for bad in ({"policies": ["root"]}, {"policies": ["nope"]}, {"policies": []}, {"ttl": "0s"}, {"ttl": "forever"}, {"name": ""}):
            self.assertEqual(self.call("/api/token/create", {"policies": ["tok"], "ttl": "1h", "name": "t", **bad}, sid)[0], 400, bad)
        out = self.ok(sid, "/api/token/create", policies=["tok"], ttl="2h", name="app")
        self.assertEqual(out["seconds"], 7200)
        _, listed = self.call("/api/tokens", sid=sid)
        self.assertNotIn(out["token"], json.dumps(listed))
        t = next(t for t in listed["tokens"] if t["accessor"] == out["accessor"])
        self.assertEqual((t["name"], t["app"], t["mine"]), ("app", True, False))
        self.ok(sid, "/api/token/revoke", accessor=out["accessor"])
        self.assertEqual(self.call("/api/login", {"token": out["token"]})[0], 403)
        me = next(t for t in listed["tokens"] if t["mine"])
        self.assertEqual(self.call("/api/token/revoke", {"accessor": me["accessor"]}, sid)[0], 400)

    def policies(self):
        return set(self.root.req("LIST", "sys/policies/acl")["data"]["keys"])

    def test_token_straight_from_secrets(self):
        sid = self.login()
        for n in ("s/One Key", "s/two", "s/three"):
            self.ok(sid, "/api/secret/put", mount="local/pc/", path=n, fields={"key": {"value": n}})
        grants, before = {"local/pc/s/One Key": "read", "local/pc/s/two": "write"}, self.policies()
        plan = self.ok(sid, "/api/token/plan", grants=grants)
        self.assertEqual((plan["name"], plan["exists"]), ("pc-one-key-and-1-more-mixed", False))
        self.assertEqual(self.policies(), before, "looking at the plan changed something")
        out = self.ok(sid, "/api/token/for-secrets", grants=grants, plan=plan, ttl="1h", name="app")
        self.assertEqual(self.policies() - before, {plan["name"]})
        _, data = self.call("/api/data", sid=sid)
        made = [p for p in data["policies"] if p["made"]]
        self.assertEqual([(p["name"], p["text"]) for p in made], [(plan["name"], plan["text"])])

        # it opens those two secrets, writes only one, and nothing else
        holder = api.Vault(self.addr, out["token"])
        self.assertEqual(holder.req("GET", "local/pc/data/s/One Key")["data"]["data"], {"key": "s/One Key"})
        holder.req("PATCH", "local/pc/data/s/two", {"data": {"key": "new"}})
        for method, path, body in (("PATCH", "local/pc/data/s/One Key", {"data": {"key": "x"}}), ("GET", "local/pc/data/s/three", None),
                                   ("DELETE", "local/pc/data/s/two", None), ("LIST", "local/pc/metadata/s", None)):
            with self.assertRaises(api.VaultError) as e:
                holder.req(method, path, body)
            self.assertEqual(e.exception.status, 403, path)

        # the same choice uses the same policy; a different one never does
        again = self.ok(sid, "/api/token/plan", grants=grants)
        self.assertEqual((again["name"], again["exists"]), (plan["name"], True))
        second = self.ok(sid, "/api/token/for-secrets", grants=grants, plan=again, ttl="1h", name="app2")
        self.assertEqual(self.policies() - before, {plan["name"]})
        for other in ({"local/pc/s/One Key": "read"}, {**grants, "local/pc/s/two": "read"}, {**grants, "local/pc/s/three": "read"}):
            self.assertFalse(self.ok(sid, "/api/token/plan", grants=other)["exists"], other)

        # unused policies go only once every token is gone, and never one the app didn't make
        clean = {plan["name"]: plan["text"]}
        self.ok(sid, "/api/token/revoke", accessor=out["accessor"])
        self.assertEqual(self.ok(sid, "/api/policy/cleanup", policies=clean), {"deleted": [], "kept": [plan["name"]]})
        self.ok(sid, "/api/token/revoke", accessor=second["accessor"])
        self.assertEqual(self.call("/api/policy/cleanup", {"policies": {plan["name"]: plan["text"] + "# older"}}, sid)[0], 409)
        self.assertEqual(self.ok(sid, "/api/policy/cleanup", policies=clean), {"deleted": [plan["name"]], "kept": []})
        self.assertEqual(self.policies(), before)
        self.root.req("PUT", "sys/policies/acl/byhand", {"policy": plan["text"].split("\n\n", 1)[1]})
        self.assertEqual(self.call("/api/policy/cleanup", {"policies": {"byhand": plan["text"].split("\n\n", 1)[1]}}, sid)[0], 400)
        # but one written by hand is reused when it gives exactly this access
        self.assertEqual(self.ok(sid, "/api/token/plan", grants=grants)["name"], "byhand")
        wide = plan["text"] + 'path "sys/health" { capabilities = ["read"] }\n'
        self.root.req("PUT", "sys/policies/acl/byhand", {"policy": wide})
        self.assertFalse(self.ok(sid, "/api/token/plan", grants=grants)["exists"])
        self.root.req("DELETE", "sys/policies/acl/byhand")

    def test_limits_for_an_ai_agent(self):
        sid = self.login()
        self.ok(sid, "/api/secret/put", mount="local/pc/", path="ai", fields={"key": {"value": "v"}})
        grants = {"local/pc/ai": "read"}
        plan = self.ok(sid, "/api/token/plan", grants=grants)
        good = {"grants": grants, "plan": plan, "ttl": "2h", "name": "agent", "agent": True}
        for ttl in ("25h", "2d", "1440m1s", "86401s"):
            self.assertEqual(self.call("/api/token/for-secrets", {**good, "ttl": ttl}, sid)[0], 400, ttl)
        self.assertNotIn(plan["name"], self.policies())
        out = self.ok(sid, "/api/token/for-secrets", **{**good, "renewable": True})  # asking for renewable doesn't help
        self.assertEqual((out["seconds"], out["warnings"]), (7200, []))
        mine = api.Vault(self.addr, out["token"])
        info = mine.req("GET", "auth/token/lookup-self")["data"]
        self.assertEqual((info["renewable"], info["explicit_max_ttl"], info["meta"]["for"]), (False, 7200, "ai-agent"))
        for path, body in (("auth/token/renew-self", {}), ("auth/token/create", {"policies": [plan["name"]]}), ("sys/policies/acl/" + plan["name"], {"policy": "x"})):
            with self.assertRaises(api.VaultError):
                mine.req("POST", path, body)
        self.assertEqual(mine.req("GET", "local/pc/data/ai")["data"]["data"], {"key": "v"})
        listed = {t["accessor"]: t["agent"] for t in self.call("/api/tokens", sid=sid)[1]["tokens"]}
        self.assertTrue(listed[out["accessor"]])
        self.assertEqual(sum(listed.values()), 1)
        self.root.req("DELETE", "sys/policies/acl/" + plan["name"])

        # policies that could loosen the limits are refused for an agent, and still allowed for a person
        self.root.req("PUT", "sys/policies/acl/" + api.ADMIN_POLICY, {"policy": api.ADMIN_TEXT})
        rules = {"ai-wide": ('path "sys/pol*" { capabilities = ["update"] }', 400), "ai-star": ('path "*" { capabilities = ["read", "sudo"] }', 400),
                 "ai-tokens": ('path "auth/token/create" { capabilities = ["update"] }', 400), "ai-ok": ('path "local/*" { capabilities = ["read", "list"] }', 200),
                 "ai-own": ('path "auth/token/revoke-self" { capabilities = ["update"] }', 200)}
        for name, (text, want) in rules.items():
            self.root.req("PUT", "sys/policies/acl/" + name, {"policy": text})
        for name, (text, want) in rules.items():
            body = {"policies": ["ai-ok", name], "ttl": "1h", "name": "x"}
            self.assertEqual(self.call("/api/token/create", {**body, "agent": True}, sid)[0], want, name)
            self.assertEqual(self.call("/api/token/create", body, sid)[0], 200, name)
        self.assertEqual(self.call("/api/token/create", {"policies": [api.ADMIN_POLICY], "ttl": "1h", "name": "x", "agent": True}, sid)[0], 400)
        flags = {p["name"]: bool(p["not_for_agents"]) for p in self.call("/api/data", sid=sid)[1]["policies"]}
        for name, (_, want) in rules.items():
            self.assertEqual(flags[name], want == 400, name)
            self.root.req("DELETE", "sys/policies/acl/" + name)

    def test_token_from_secrets_leaves_nothing_behind_when_it_fails(self):
        sid, before = self.login(), self.policies()
        self.ok(sid, "/api/secret/put", mount="local/pc/", path="f1", fields={"key": {"value": "v"}})
        grants = {"local/pc/f1": "read"}
        plan = self.ok(sid, "/api/token/plan", grants=grants)
        good = {"grants": grants, "plan": plan, "ttl": "1h", "name": "t"}
        for bad, status in (({"name": ""}, 400), ({"ttl": "0s"}, 400), ({"uses": -1}, 400), ({"plan": None}, 409),
                            ({"grants": {}}, 400), ({"grants": {"local/pc/f1": "keep"}}, 400), ({"grants": {"nowhere/x": "read"}}, 400),
                            ({"grants": {"local/pc/f1": "write"}}, 409), ({"plan": {**plan, "text": 'path "*" { capabilities = ["sudo"] }'}}, 409)):
            self.assertEqual(self.call("/api/token/for-secrets", {**good, **bad}, sid)[0], status, bad)
        self.assertEqual(self.policies(), before)
        # may write policies but not create tokens: the new policy is taken away again
        self.root.req("PUT", "sys/policies/acl/half", {"policy": 'path "sys/policies/acl*" { capabilities = ["create", "read", "update", "delete", "list"] }\n'
                                                                'path "local/pc/*" { capabilities = ["read", "list"] }'})
        half = self.login(self.root.req("POST", "auth/token/create", {"policies": ["half"]})["auth"]["client_token"])
        plan = self.ok(half, "/api/token/plan", grants=grants)
        self.assertEqual(self.call("/api/token/for-secrets", {**good, "plan": plan}, half)[0], 403)
        self.assertEqual(self.policies() - before, {"half"})
        # and it can't see the tokens, so it can't call a policy unused
        self.root.req("PUT", "sys/policies/acl/" + plan["name"], {"policy": plan["text"]})
        self.assertEqual(self.call("/api/policy/cleanup", {"policies": {plan["name"]: plan["text"]}}, half)[0], 403)
        self.root.req("PUT", "sys/policies/acl/half", {"policy": 'path "sys/policies/acl*" { capabilities = ["read", "delete", "list"] }\n'
                                                                'path "auth/token/accessors*" { capabilities = ["list", "sudo"] }'})
        self.assertEqual(self.call("/api/policy/cleanup", {"policies": {plan["name"]: plan["text"]}}, half)[0], 403)
        self.assertIn(plan["name"], self.policies())
        for n in ("half", plan["name"]):
            self.root.req("DELETE", "sys/policies/acl/" + n)

    def test_limited_admin_can_run_the_app_but_not_destroy_a_server(self):
        self.root.req("PUT", "sys/policies/acl/" + api.ADMIN_POLICY, {"policy": api.ADMIN_TEXT})
        made = self.root.req("POST", "auth/token/create-orphan", {"policies": [api.ADMIN_POLICY], "ttl": "1h"})["auth"]
        sid = self.login(made["client_token"])
        self.ok(sid, "/api/server/add", group="cloud", name="web", description="Web hosting")
        at = {"mount": "cloud/web/", "path": "api-token"}
        self.ok(sid, "/api/secret/put", **at, fields={"token": {"value": "v"}}, note="n")
        self.ok(sid, "/api/secret/put", **at, version=1, fields={"token": {"value": "w"}})
        self.ok(sid, "/api/secret/details", **at, note="m", fields={"token": {"source": "$HOME/t"}})
        self.ok(sid, "/api/secret/delete", **at)
        self.ok(sid, "/api/secret/undelete", **at, version=2)
        child = self.token_for(sid, "web-read", {"cloud/web/api-token": "read"})
        grants = {"cloud/web/api-token": "write"}
        plan = self.ok(sid, "/api/token/plan", grants=grants)
        one = self.ok(sid, "/api/token/for-secrets", grants=grants, plan=plan, ttl="1h", name="deploy")
        self.assertEqual(one["policy"], "web-api-token-write")
        self.ok(sid, "/api/token/revoke", accessor=one["accessor"])
        self.assertEqual(self.ok(sid, "/api/policy/cleanup", policies={plan["name"]: plan["text"]})["deleted"], [plan["name"]])
        _, data = self.call("/api/data", sid=sid)
        self.assertEqual(data["problems"], [])
        self.assertEqual(self.call("/api/tokens", sid=sid)[0], 200)
        self.assertNotIn(self.call("/api/activity", sid=sid)[1]["state"], ("denied", "error"))
        admin = api.Vault(self.addr, made["client_token"])
        for method, path in (("DELETE", "sys/mounts/cloud/web"), ("DELETE", "sys/audit/file"), ("PUT", "sys/audit/more"), ("PUT", "sys/seal"), ("GET", "sys/auth")):
            with self.assertRaises(api.VaultError):
                admin.req(method, path)
        # a token made in the app outlives the token that made it
        self.root.req("POST", "auth/token/revoke-accessor", {"accessor": made["accessor"]})
        self.assertEqual(api.Vault(self.addr, child).req("GET", "cloud/web/data/api-token")["data"]["data"], {"token": "w"})

    # -- activity
    def activity(self, sid):
        status, out = self.call("/api/activity", sid=sid)
        self.assertEqual(status, 200, out)
        return out

    def test_activity_shows_who_used_which_secret(self):
        sid, path, made = self.login(), os.path.join(self.home.name, "audit.log"), []
        self.assertEqual(self.activity(sid)["state"], "off")
        self.root.req("PUT", "sys/audit/file", {"type": "file", "options": {"file_path": path, "mode": "0640"}})
        try:
            self.assertEqual(self.activity(sid)["events"], [])
            for name in ("seen", "hidden"):
                self.ok(sid, "/api/secret/put", mount="local/pc/", path=name, fields={"key": {"value": "s3cret-" + name}})
            grants = {"local/pc/seen": "read"}

            def make(name, ttl, agent=True):
                plan = self.ok(sid, "/api/token/plan", grants=grants)
                made.append(self.ok(sid, "/api/token/for-secrets", grants=grants, plan=plan, ttl=ttl, name=name, agent=agent))
                return made[-1]
            helper, late, gone, script = make("helper", "1h"), make("late", "2s"), make("gone", "1h"), make("script", "1h", False)

            def latest(token, location="local/pc/data/seen", method="GET", body=None):
                try:
                    api.Vault(self.addr, token).req(method, location, body)
                except api.VaultError:
                    pass
                e = self.activity(sid)["events"][0]
                return e["token"], e["agent"], e["action"], e["why"], e["location"]

            self.assertEqual(latest(helper["token"]), ("helper", True, "read", "", "local/pc/seen"))
            self.assertEqual(latest(script["token"]), ("script", False, "read", "", "local/pc/seen"))
            self.assertEqual(latest(helper["token"], "local/pc/data/hidden"), ("helper", True, "read", "policy", "local/pc/hidden"))
            self.assertEqual(latest(helper["token"], "local/pc/data/seen", "POST", {"data": {"key": "x"}})[3:], ("policy", "local/pc/seen"))
            self.assertEqual(latest(helper["token"], "auth/token/create", "POST", {}), ("helper", True, "vault", "policy", "auth/token/create"))
            self.assertEqual(latest(ROOT, "local/pc/data/nothing"), ("root", False, "empty", "", "local/pc/nothing"))
            self.ok(sid, "/api/token/revoke", accessor=gone["accessor"])
            self.assertEqual(latest(gone["token"]), ("gone", True, "read", "revoked", "local/pc/seen"))
            self.assertEqual(latest("hvs.made-up"), ("", False, "read", "unknown", "local/pc/seen"))
            time.sleep(2.2)
            self.assertEqual(latest(late["token"]), ("late", True, "read", "expired", "local/pc/seen"))  # never used before
            e = self.activity(sid)["events"][0]
            self.assertTrue(e["refused"] and e["ended"] < e["time"].replace("Z", "+00:00"), e)
            self.assertEqual((e["ip"], e["program"]), ("127.0.0.1", "Vault Manager"))

            # the vault command, whose first request isn't for the secret itself
            before = len(self.activity(sid)["events"])
            run = lambda token: subprocess.run([VAULT, "kv", "get", "local/pc/seen"], env={**self.env, "VAULT_TOKEN": token}, capture_output=True)
            self.assertEqual(run(helper["token"]).returncode, 0)
            self.assertNotEqual(run(late["token"]).returncode, 0)
            events = self.activity(sid)["events"]
            self.assertEqual(len(events), before + 2, "one line for each command")
            self.assertEqual([(e["token"], e["why"], e["program"]) for e in events[:2]], [("late", "expired", "vault command"), ("helper", "", "vault command")])
            self.assertNotIn("s3cret", json.dumps(events))

            # started again, the app finds the same in the file
            activity._logs.clear()
            self.assertEqual(self.activity(sid)["events"], events)
            # the file is emptied to save space: names are still known
            os.truncate(path, 0)
            self.assertEqual(latest(late["token"])[:4], ("late", True, "read", "expired"))

            # who may see it, and when it can't be read
            self.assertEqual(self.activity(self.login(helper["token"]))["state"], "denied")
            os.chmod(path, 0)
            if os.geteuid():
                self.assertEqual((self.activity(sid)["state"], self.activity(sid)["group"]), ("unreadable", ""))
            os.remove(path)
            self.assertEqual(self.activity(sid)["state"], "elsewhere")
            self.web.audit_log = os.path.join(self.home.name, "copy.log")  # as with --audit-log
            Path(self.web.audit_log).touch()
            self.assertEqual(self.activity(sid)["state"], "ok")
        finally:
            self.web.audit_log = ""
            self.root.req("DELETE", "sys/audit/file")
            activity._logs.clear()
            for t in made:
                with contextlib.suppress(api.VaultError):  # expired or revoked already
                    self.root.req("POST", "auth/token/revoke-accessor", {"accessor": t["accessor"]})
            for name in {t["policy"] for t in made}:
                self.root.req("DELETE", "sys/policies/acl/" + name)

    def test_activity_understands_other_logs(self):
        def entry(path, op="read", error="", mount="kv/", kind="kv", data=None, **auth):
            return json.dumps({"type": "response", "time": "2026-01-02T03:04:05.123456789Z", "error": error, "auth": auth,
                               "request": {"path": path, "operation": op, "mount_type": kind, "mount_point": mount, "client_token": "h1",
                                           "remote_address": "10.0.0.7"}, "response": {"data": data}})
        lines = [entry("kv/old", data={"a": "b"}, display_name="ldap-sam"), entry("kv/metadata/x", "list", display_name="ldap-sam"),
                 entry("db/creds/x", kind="database", mount="db/", display_name="ldap-sam"), "[]", '{"type":"response"}',
                 entry("kv/data/a/b", "patch", display_name="token-x", accessor="a1", policies=["p"]),
                 entry("kv/metadata/a/b", "delete", display_name="token-x", accessor="a1"), entry("kv/data/c", error="disk full", display_name="ldap-sam")]
        path = os.path.join(self.home.name, "made-up.log")
        with open(path, "w") as f:
            f.write("".join("vault: " + x + "\n" for x in lines))
        log = activity.Log(path, "vault: ")
        got = [(e["token"], e["action"], e["location"], e["ip"]) for e in log.refresh()["events"]]
        self.assertEqual(got, [("ldap-sam", "failed", "kv/c", "10.0.0.7"), ("x", "erased", "kv/a/b", "10.0.0.7"),
                               ("x", "changed", "kv/a/b", "10.0.0.7"), ("ldap-sam", "read", "kv/old", "10.0.0.7")])
        # a line Vault is still writing is read once it's complete
        for part, count in ((lines[0][:90], 4), (lines[0][90:], 4), ("\n", 5), ("", 5)):
            with open(path, "a") as f:
                f.write(part)
            self.assertEqual(len(log.refresh()["events"]), count)


if __name__ == "__main__":
    unittest.main()
