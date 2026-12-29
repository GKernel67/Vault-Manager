"""Who used which secret, read from Vault's own audit log.

Vault writes a line for every request, but offers no way to ask for them through
its API, so this reads the log file itself. It never changes the file.

Tokens appear in the log only as fingerprints (HMACs). A request with an expired or
revoked token is logged without a name, so names are remembered per fingerprint from
the lines before it.
"""
from __future__ import annotations

import ipaddress
import json
import ntpath
import os
import posixpath
import re
import stat
import threading
from collections import deque
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import vault_api as api

try:
    import grp
except ImportError:  # Windows
    grp = None

FIRST_READ = 64 * 1024 * 1024  # how far back to look in a large log
KEEP = 5000  # events
PREFLIGHT = "sys/internal/ui/mounts/"  # the vault command asks this before it reads a secret
KV2 = {"data": None, "delete": "deleted", "undelete": "restored", "destroy": "erased"}
CHANGES = {"read": "read", "create": "created", "update": "changed", "patch": "changed", "delete": "deleted"}


def _time(text):
    """Vault writes nanoseconds, which Python can't parse."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", text or "")
    if not m:
        return None
    return datetime.fromisoformat(m[1] + (m[2] or ".0")[:7].ljust(7, "0") + ("+00:00" if m[3] == "Z" else m[3])).astimezone(timezone.utc)


def _program(headers):
    """What the program called itself. It can say anything, so this is only a hint."""
    said = ((headers or {}).get("user-agent") or [""])[0]
    for start, name in (("vault-manager", "Vault Manager"), ("Go-http-client", "vault command"), ("curl/", "curl"),
                        ("python", "Python"), ("node", "Node.js"), ("axios", "Node.js")):
        if said.lower().startswith(start.lower()):
            return name
    return "PowerShell" if "PowerShell" in said else "Browser" if said.startswith("Mozilla/") else said[:40]


def _target(req):
    """(location, action) for a request about a secret, otherwise ("", "")."""
    path, op, mount = req.get("path") or "", req.get("operation") or "", req.get("mount_point") or ""
    if path.startswith(PREFLIGHT):
        return path[len(PREFLIGHT):].rstrip("/"), "asked"
    if req.get("mount_type") not in ("kv", "generic") or not path.startswith(mount):
        return "", ""
    area, _, name = path[len(mount):].partition("/")
    if area in KV2 and name:
        return mount + name, KV2[area] or CHANGES.get(op, "")
    if area in ("metadata", "subkeys"):
        return mount + name, "erased" if area == "metadata" and op == "delete" and name else "looked"
    return path, "looked" if op == "list" else CHANGES.get(op, "")  # KV version 1


class Log:
    """One audit log, read a bit further each time."""

    def __init__(self, path, prefix=""):
        self.path, self.prefix, self.lock = path, prefix.encode(), threading.Lock()
        self.file, self.pos, self.since, self.cut = None, 0, "", False
        self.events, self.tokens, self.names = deque(maxlen=KEEP), {}, {}  # names: fingerprint -> accessor -> token

    def refresh(self):
        with self.lock, open(self.path, "rb") as f:
            st = os.fstat(f.fileno())
            if self.file != (st.st_dev, st.st_ino) or st.st_size < self.pos:  # the first time, or a new file took its place
                self.file, self.pos = (st.st_dev, st.st_ino), 0
                if st.st_size > FIRST_READ:
                    f.seek(st.st_size - FIRST_READ)
                    f.readline()
                    self.pos, self.cut = f.tell(), True
            f.seek(self.pos)
            for line in f:
                if not line.endswith(b"\n"):
                    break  # still being written
                self.pos += len(line)
                if b'"type":"request"' not in line:
                    try:
                        self._entry(json.loads(line[len(self.prefix):] if line.startswith(self.prefix) else line))
                    except (ValueError, TypeError, AttributeError, KeyError):
                        pass  # not an entry we understand
            return {"events": list(self.events)[::-1], "since": self.since, "cut": self.cut or len(self.events) == KEEP}

    def _learn(self, auth, now, fresh):
        """Remember who a token belongs to. `fresh`: it was just created or renewed."""
        if not auth.get("display_name") and not auth.get("accessor"):
            return None
        key, ttl = auth.get("accessor"), auth.get("token_ttl") or 0
        who = self.tokens.get(key)
        if who is None:
            name = "root" if "root" in (auth.get("policies") or []) else re.sub(r"^token-", "", auth.get("display_name") or "token")
            who = {"name": name, "ends": None, "revoked": None, "agent": (auth.get("metadata") or {}).get("for") == api.AGENT}
            if not key:
                return who  # a batch token: Vault gives it no accessor
            self.tokens[key] = who
            start = now if fresh else _time(auth.get("token_issue_time"))
            who["ends"] = start + timedelta(seconds=ttl) if start and ttl else None
        elif fresh and ttl:
            who["ends"] = now + timedelta(seconds=ttl)
        if auth.get("client_token"):
            self.names[auth["client_token"]] = key
        return who

    def _entry(self, e):
        now, req, auth, error = _time(e.get("time")), e.get("request") or {}, e.get("auth") or {}, e.get("error") or ""
        if not now or e.get("type") != "response":
            return
        self.since = self.since or e["time"]
        res, path = e.get("response") or {}, req.get("path") or ""
        who = self._learn(auth, now, False)
        if who and auth.get("accessor") and req.get("client_token"):
            self.names[req["client_token"]] = auth["accessor"]
        if res.get("auth"):
            self._learn(res["auth"], now, True)
        if not error and path.startswith("auth/token/revoke"):
            data = req.get("data") or {}
            gone = auth.get("accessor") if path.endswith("-self") else data.get("accessor") or self.names.get(data.get("token"))
            if gone in self.tokens:
                self.tokens[gone]["revoked"] = now

        where, action = _target(req)
        denied, why = "permission denied" in error, ""
        if denied:
            if who:
                why = "policy"
            else:
                who = self.tokens.get(self.names.get(req.get("client_token")) or self.names.get(auth.get("client_token")))
                if not who:
                    why = "unknown" if req.get("client_token") else "none"
                elif who["revoked"] and now >= who["revoked"]:
                    why = "revoked"
                elif who["ends"] and now >= who["ends"] - timedelta(seconds=1):
                    why = "expired"
                else:
                    why = "ended"
        agent = bool(who and who["agent"])
        if denied and agent and not where:
            where, action = path, "vault"  # an agent trying something other than a secret is worth knowing
        if not where or (not denied and action in ("asked", "looked", "")) or (denied and action == "looked" and not agent):
            return
        if error and not denied:
            action, why = "failed", action
        elif action == "read" and not denied and not self._has_value(res.get("data"), path == where):
            action = "empty"
        ended = who and {"expired": who["ends"], "revoked": who["revoked"]}.get(why)
        self.events.append({"time": e["time"], "location": where, "action": action, "refused": denied, "why": why,
                            "ended": ended.isoformat() if ended else "", "token": who["name"] if who else "", "agent": agent,
                            "ip": req.get("remote_address") or "", "program": _program(req.get("headers"))})

    @staticmethod
    def _has_value(data, version1):
        return bool(data) if version1 else bool((data or {}).get("data"))


_logs, _lock = {}, threading.Lock()


def _this_computer(host):
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _group(path):
    """The group that may read the file, or "" if there is none."""
    try:
        st = os.stat(path)
        return grp.getgrgid(st.st_gid).gr_name if grp and st.st_mode & stat.S_IRGRP else ""
    except (OSError, KeyError):
        return ""


def report(v, given=""):
    """The latest events, or why there are none. `given`: the log's path, if the app was started with one.

    Asking Vault for its audit settings also checks that this token may see the log."""
    try:
        found = v.req("GET", "sys/audit").get("data") or {}
    except api.VaultError as e:
        if e.status == 403 and "doesn't accept" not in e.message:
            return {"state": "denied"}
        raise
    files = [d.get("options") or {} for _, d in sorted(found.items()) if d.get("type") == "file"]
    files = [o for o in files if o.get("file_path") not in ("stdout", "discard", None) and o.get("format", "json") == "json"]
    path, prefix = given or (files[0]["file_path"] if files else ""), files[0].get("prefix", "") if files else ""
    if not path:
        return {"state": "other" if found else "off"}
    if not given and not _this_computer(urlsplit(v.addr).hostname):
        return {"state": "elsewhere", "path": path}
    if not given and not os.path.isabs(path):
        return {"state": "elsewhere" if ntpath.isabs(path) or posixpath.isabs(path) else "relative", "path": path}
    with _lock:
        log = _logs.get((path, prefix)) or _logs.setdefault((path, prefix), Log(path, prefix))
    try:
        return {"state": "ok", "path": path, **log.refresh()}
    except PermissionError:
        return {"state": "unreadable", "path": path, "group": _group(path)}
    except OSError:
        return {"state": "elsewhere", "path": path}
