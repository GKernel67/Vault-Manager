#!/usr/bin/env python3
"""Vault Manager: an AI guardrail for the keys and passwords in HashiCorp Vault.

A local web page for giving an AI agent a short-lived token for the few secrets it
needs, instead of the keys themselves or a token that opens everything.

Run `python server.py --open`, then paste your Vault token into the page.
Needs Python 3.8 or newer and nothing else.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import secrets
import socket
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import activity
import vault_api as api

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
ACTIONS = {
    "/api/server/add": api.add_server,
    "/api/secret/get": api.get_value,
    "/api/secret/put": api.put,
    "/api/secret/details": api.details,
    "/api/secret/remove-field": api.remove_field,
    "/api/secret/rename-field": api.rename_field,
    "/api/secret/delete": api.delete,
    "/api/secret/undelete": api.undelete,
    "/api/policy/preview": api.policy_preview,
    "/api/policy/save": api.policy_save,
    "/api/policy/delete": api.policy_delete,
    "/api/policy/cleanup": api.policy_cleanup,
    "/api/token/create": api.token_create,
    "/api/token/plan": api.token_plan,
    "/api/token/for-secrets": api.token_for_secrets,
    "/api/token/revoke": api.token_revoke,
}
READS = {"/api/data": api.overview, "/api/tokens": api.token_list, "/api/me": api.whoami}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
MAX_BODY = 3 * 1024 * 1024


def code_version():
    """Changes whenever the app's own code does."""
    digest = hashlib.sha256()
    for f in sorted(Path(__file__).resolve().parent.glob("*.py")):
        digest.update(f.name.encode() + b"\0" + f.read_bytes() + b"\0")
    return digest.hexdigest()[:16]


BUILD = code_version()


def outdated():
    """Have the files been updated since this copy started? The page is read from disk each time, this code isn't."""
    try:
        return code_version() != BUILD
    except OSError:
        return False


class Sessions:
    """Vault tokens, in memory only, dropped after `idle` seconds without use."""

    def __init__(self, idle):
        self.idle, self._items, self._lock = idle, {}, threading.Lock()

    def add(self, vault):
        sid = secrets.token_urlsafe(32)
        with self._lock:
            self._items[sid] = [vault, time.monotonic()]
        return sid

    def get(self, sid):
        self.sweep()
        with self._lock:
            item = self._items.get(sid or "")
            if not item:
                return None
            item[1] = time.monotonic()
            return item[0]

    def drop(self, sid):
        with self._lock:
            self._items.pop(sid or "", None)

    def sweep(self):
        limit = time.monotonic() - self.idle
        with self._lock:
            for sid in [s for s, item in self._items.items() if item[1] < limit]:
                del self._items[sid]


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "VaultManager", ""
    timeout = 30

    def log_message(self, fmt, *args):
        pass  # request bodies hold secrets, so nothing is logged

    def _send(self, status, body=b"", ctype="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        for k, x in HEADERS.items():
            self.send_header(k, x)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _local(self):
        """Only answer pages served from this address (stops DNS rebinding)."""
        hosts = self.server.hosts
        origin = self.headers.get("Origin")
        return self.headers.get("Host", "").lower() in hosts and \
            (origin is None or origin.lower() in {"http://" + h for h in hosts})

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if not self._local():
            return self._send(403, {"error": "Open the app at http://127.0.0.1:%d" % self.server.server_port})
        if path in STATIC:
            name, ctype = STATIC[path]
            return self._send(200, (Path(__file__).parent / "static" / name).read_bytes(), ctype)
        if path == "/api/status":
            return self._run(self._status)
        if path == "/api/activity":
            return self._run(lambda: activity.report(self._vault(), self.server.audit_log))
        if path in READS:
            return self._run(lambda: READS[path](self._vault()))
        self._send(404, {"error": "Not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if not self._local() or not self.headers.get("Origin"):
            return self._send(403, {"error": "This request didn't come from the app's own page."})
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self._send(415, {"error": "Expected JSON."})
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._send(411, {"error": "Missing length."})
        if not 0 <= size <= MAX_BODY:
            return self._send(413, {"error": "That's too large. Vault keeps secrets of up to about 1 MB."})
        try:
            body = json.loads(self.rfile.read(size) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._send(400, {"error": "Expected a JSON object."})
        if path == "/api/check":
            return self._run(lambda: {**self._check(body.get("port")), "outdated": outdated()})
        if path == "/api/login":
            return self._run(lambda: self._login(body))
        if path == "/api/logout":
            self.server.sessions.drop(self.headers.get("X-Session"))
            return self._send(200, {})
        if path == "/api/stop":  # a newer copy is starting and wants this port
            if not outdated():
                return self._send(409, {"error": "This copy is up to date."})
            self._send(200, {})
            return threading.Thread(target=self.server.shutdown, daemon=True).start()
        if path == "/api/touch":
            return self._run(lambda: self._vault() and {})
        if path in ACTIONS:
            return self._run(lambda: self._act(ACTIONS[path], body))
        self._send(404, {"error": "Not found"})

    def _run(self, fn):
        try:
            self._send(200, fn())
        except api.AppError as e:
            self._send(e.status, {"error": e.message})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # don't leak request details into the page or console
            print("Unexpected %s in %s" % (type(e).__name__, self.path.split("?", 1)[0]), file=sys.stderr)
            self._send(500, {"error": "Something went wrong in the app (%s)." % type(e).__name__})

    def _act(self, fn, body):
        vault = self._vault()
        known = fn.__code__.co_varnames[1 : fn.__code__.co_argcount]
        extra = set(body) - set(known)
        if extra:
            raise api.AppError("Unexpected input: " + ", ".join(sorted(extra)))
        return fn(vault, **body)

    def _vault(self):
        vault = self.server.sessions.get(self.headers.get("X-Session"))
        if not vault:
            raise api.AppError("You're signed out. Paste your Vault token to continue.", 401)
        return vault

    def _status(self):
        return {"addr": self.server.vault_addr, "idle": self.server.sessions.idle, "build": BUILD, "outdated": outdated(),
                "starter": "start.cmd" if os.name == "nt" else "start.sh", **self._check(None)}

    def _check(self, port):
        """What answers on this port? Sends no token. Nothing here can unseal Vault: that stays on the command line."""
        vault = self.server.vault(port=port)
        u = urlsplit(vault.addr)
        return {"vault": vault.addr, "host": u.hostname, "port": u.port or (443 if u.scheme == "https" else 80), **api.health(vault)}

    def _login(self, body):
        token = body.get("token")
        token = token.strip() if isinstance(token, str) else ""
        if not token or len(token) > 4096 or not token.isascii() or not token.isprintable():
            raise api.AppError("Paste a Vault token.")
        port = body.get("port")
        state = self._check(port)  # so a token is never sent to something that isn't Vault
        if not state["ok"]:
            raise api.AppError(state["problem"], 503)
        vault = self.server.vault(token, port)
        me = api.whoami(vault)
        return {"session": self.server.sessions.add(vault), "me": me}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR would let another program share the port.
    allow_reuse_address = os.name != "nt"

    def __init__(self, port, vault_addr, cafile=None, idle=900, on_request=None, audit_log=""):
        self.vault_addr, self._cafile, self._on_request = vault_addr.rstrip("/"), cafile, on_request
        self.sessions, self.audit_log = Sessions(idle), audit_log
        self.vault()  # check the address before starting
        super().__init__(("127.0.0.1", port), Handler)
        self.hosts = {"127.0.0.1:%d" % self.server_port, "localhost:%d" % self.server_port}
        threading.Thread(target=self._sweeper, daemon=True).start()

    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def vault(self, token="", port=None):
        """A client for the Vault this app was started for, on another port if one was picked when signing in."""
        addr = self.vault_addr
        if port is not None:
            if type(port) is not int or not 1 <= port <= 65535:
                raise api.AppError("The port must be a number from 1 to 65535.")
            u = urlsplit(addr)
            addr = u._replace(netloc="%s:%d" % ("[%s]" % u.hostname if ":" in u.hostname else u.hostname, port)).geturl()
        return api.Vault(addr, token, self._cafile, self._on_request)

    def _sweeper(self):
        while True:
            time.sleep(10)
            self.sessions.sweep()


def _ask(port, method, path):
    """Ask whatever listens on the port. Returns its JSON answer if it is this app, otherwise None."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, None if method == "GET" else "{}",
                     {"Content-Type": "application/json", "Origin": "http://127.0.0.1:%d" % port})
        res = conn.getresponse()
        out = json.loads(res.read())
        return out if res.status == 200 and res.getheader("Server", "").startswith(Handler.server_version) else None
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        conn.close()


def _take_over(port, vault_addr, **options):
    """Stop an outdated copy and start on its port. None if that doesn't work."""
    if _ask(port, "POST", "/api/stop") is None:
        print("An older copy is still running on port %d. You can close its window." % port, flush=True)
        return None
    for _ in range(50):
        try:
            return Server(port, vault_addr, **options)
        except OSError:
            time.sleep(0.1)
    print("The older copy was stopped, but port %d isn't free yet." % port, flush=True)
    return None


def open_server(ports, vault_addr, **options):
    """Return (server, None), or (None, port) if this same version already runs on that port."""
    for port in ports:
        try:
            return Server(port, vault_addr, **options), None
        except OSError as e:
            error, there = e, _ask(port, "GET", "/api/status")
            if there and there.get("addr") == vault_addr.rstrip("/"):
                if there.get("build") == BUILD:
                    return None, port
                server = _take_over(port, vault_addr, **options)
                if server:
                    print("Replaced the older copy that was running.", flush=True)
                    return server, None
            else:
                print("Port %d is used by another program." % port, flush=True)
    raise error


def open_page(url):
    """Open the browser, but not a text one inside the terminal when there is no desktop, such as over SSH."""
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        print("There is no desktop here, so open the address yourself.", flush=True)
    else:
        webbrowser.open(url)


def main():
    p = argparse.ArgumentParser(description="An AI guardrail for the keys and passwords in HashiCorp Vault.")
    p.add_argument("--port", type=int, help="port for this app's page, not for Vault (default: 8210, or the next free one up to 8219)")
    p.add_argument("--vault-addr", default=os.environ.get("VAULT_ADDR") or "http://127.0.0.1:8200",
                   help="where Vault is (default: %(default)s); the port can also be changed on the sign-in page")
    p.add_argument("--ca-cert", default=os.environ.get("VAULT_CACERT"), help="CA file for an https:// Vault")
    p.add_argument("--audit-log", default="", metavar="FILE", help="Vault's audit log, if the app can't find it by itself")
    p.add_argument("--open", action="store_true", help="open the page in your browser")
    a = p.parse_args()
    try:
        server, running = open_server([a.port] if a.port else range(8210, 8220), a.vault_addr, cafile=a.ca_cert, audit_log=a.audit_log)
    except api.AppError as e:
        sys.exit(e.message)
    except (OSError, OverflowError) as e:
        sys.exit("Vault Manager couldn't start: %s. Try another port, such as --port 8300." % (getattr(e, "strerror", None) or e))
    if running:
        url = "http://127.0.0.1:%d" % running
        print("Vault Manager is already running at %s" % url)
        if a.open:
            open_page(url)
        return
    url = "http://127.0.0.1:%d" % server.server_port
    print("Vault Manager is at %s and uses Vault at %s\nPress Ctrl+C to stop." % (url, server.vault_addr), flush=True)
    if a.open:
        threading.Timer(0.5, open_page, [url]).start()
    try:
        server.serve_forever()
        print("A newer copy took over. You can close this window.")
    except KeyboardInterrupt:
        print("\nStopped.")
    server.server_close()


if __name__ == "__main__":
    main()
