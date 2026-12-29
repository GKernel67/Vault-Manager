"""Everything the app does in Vault, through Vault's HTTP API."""
from __future__ import annotations

import base64
import http.client
import json
import re
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import commands
import policy_hcl

BUILTIN = ("root", "default", "default-ceiling")
ADMIN_POLICY = "vault-manager-admin"
AGENT = "ai-agent"
NOTE, SRC, ENC = "vm_note", "vm_src_", "vm_enc_"
# The first line marks a policy this app made for a token, so it can offer to tidy it up later.
MADE = "# Made by Vault Manager for tokens created from chosen secrets."
MADE_TEXT = MADE + "\n# The app offers to delete it once no token uses it. To keep it, remove these two lines.\n\n"

ACTIVITY_TEXT = """\
# Activity: see where Vault keeps its log. It can't turn the log on or off.
path "sys/audit" {
  capabilities = ["read", "sudo"]
}
"""

ADMIN_TEXT = """\
# Day-to-day access for Vault Manager, so the root token can stay locked away.
# It can manage secrets, policies and tokens. It can't delete a whole server,
# seal Vault, change sign-in methods or create root tokens.
# Whoever holds it can still write policies, so treat it as an admin token.

# Servers (one secrets engine each): see and add
path "sys/mounts" {
  capabilities = ["read"]
}
path "sys/mounts/*" {
  capabilities = ["create", "read", "update"]
}

# Policies
path "sys/policies/acl" {
  capabilities = ["list"]
}
path "sys/policies/acl/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

# Tokens
path "auth/token/create-orphan" {
  capabilities = ["create", "update", "sudo"]
}
path "auth/token/accessors" {
  capabilities = ["list", "sudo"]
}
path "auth/token/accessors/" {
  capabilities = ["list", "sudo"]
}
path "auth/token/lookup-accessor" {
  capabilities = ["create", "update"]
}
path "auth/token/revoke-accessor" {
  capabilities = ["create", "update"]
}

""" + ACTIVITY_TEXT + """
# Secrets in engines named like "secret" or "local/my-app"
""" + "".join(
    'path "%s%s/*" {\n  capabilities = [%s]\n}\n' % (depth, kind, ", ".join('"%s"' % c for c in caps))
    for depth in ("+/", "+/+/")
    for kind, caps in (
        ("data", ("create", "read", "update", "patch", "delete")),
        ("metadata", ("create", "read", "update", "patch", "list")),
        ("subkeys", ("read",)),
        ("undelete", ("create", "update")),
    )
)


class AppError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status


class VaultError(AppError):
    pass


class Vault:
    """A thin client. The token is only ever sent to the configured address."""

    def __init__(self, addr: str, token: str = "", cafile: str | None = None, on_request=None):
        u = urlsplit(addr)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise AppError("The Vault address must look like http://127.0.0.1:8200")
        self.addr, self._u, self._token, self._cafile = addr.rstrip("/"), u, token, cafile
        self._on_request = on_request

    def req(self, method: str, path: str, body=None, missing_ok=False, token=True):
        u = self._u
        headers = {"X-Vault-Request": "true", "User-Agent": "vault-manager"}
        if token:
            headers["X-Vault-Token"] = self._token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/merge-patch+json" if method == "PATCH" else "application/json"
        if self._on_request:
            self._on_request(method, path)
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=20,
                                               context=ssl.create_default_context(cafile=self._cafile))
        else:
            conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=20)
        try:
            conn.request(method, u.path.rstrip("/") + "/v1/" + quote(path, safe="/"), data, headers)
            res = conn.getresponse()
            raw = res.read()
        except ssl.SSLError as e:
            raise VaultError("Vault's certificate wasn't accepted: %s" % e, 502) from None
        except (OSError, http.client.HTTPException):
            raise VaultError("Can't reach Vault at %s. Is it running?" % self.addr, 502) from None
        finally:
            conn.close()
        try:
            out = json.loads(raw) if raw else {}
        except ValueError:
            out = {}
        out = out if isinstance(out, dict) else {}
        if res.status == 400 and b"HTTP request to an HTTPS server" in raw:
            raise VaultError("Vault uses https on this port. Start this app with --vault-addr https://%s and, for a self-signed "
                             "certificate, --ca-cert." % u.netloc, 502)
        if res.status == 404 and missing_ok:
            return None
        if res.status >= 300:
            raise self._error(res.status, out, path)
        return out

    def _error(self, status, out, path):
        errors = [re.sub(r"^\d+ errors? occurred:\s*|\s*\* ", " ", str(e)).strip() for e in out.get("errors") or []]
        text = "; ".join(e for e in errors if e)
        if status == 403:
            if "invalid token" in text:
                return VaultError("Vault doesn't accept this token. It may have expired or been revoked.", 403)
            return VaultError("Your token isn't allowed to do this (%s)." % path, 403)
        if status == 503:
            return VaultError("Vault is sealed or still starting. Unseal it from a terminal, then try again.", 503)
        if "check-and-set" in text:
            return VaultError("This secret changed since the page loaded. Reload and try again.", 409)
        if 300 <= status < 400:
            return VaultError("Vault redirected the request, which this app doesn't follow. Use the active node's address.", 502)
        return VaultError("Vault said: %s" % (text or "error %d" % status), 404 if status == 404 else 400)


# ------------------------------------------------------------------ checking input

def _clean(value, what, pattern, limit=512):
    if not isinstance(value, str) or not value or len(value) > limit or not re.fullmatch(pattern, value):
        raise AppError("That %s isn't valid." % what)
    return value


def secret_path(value):
    value = _clean(value, "secret name", r"[^\x00-\x1f\x7f]+")
    if any(p in ("", ".", "..") or p != p.strip() for p in value.split("/")):
        raise AppError("A secret name can't start or end with /, contain //, or have spaces around a part.")
    return value


def new_secret_path(value):
    value = secret_path(value)
    if not re.fullmatch(r"[A-Za-z0-9._@ /\-]+", value):
        raise AppError("Use letters, digits and . _ - @ / in secret names.")
    return value


def field_name(value, new=False):
    # Fields made elsewhere can have odd names. Only new ones are held to the strict form.
    return _clean(value, "field name", r"[A-Za-z0-9_][A-Za-z0-9._\-]*" if new else r"[^\x00-\x1f\x7f]+", 100)


def _one_line(value, what, limit=512):
    if not isinstance(value, str) or len(value) > limit or re.search(r"[\x00-\x1f\x7f]", value):
        raise AppError("The %s must be one line of at most %d characters." % (what, limit))
    return value.strip()


def _obj(value, what):
    if not isinstance(value, dict):
        raise AppError("Missing %s." % what)
    return value


# ------------------------------------------------------------------ reading

def mounts(v: Vault):
    """KV engines this token can see. Each one is a "server" in the UI."""
    found = v.req("GET", "sys/internal/ui/mounts")["data"].get("secret") or {}
    out = []
    for path, m in sorted(found.items()):
        if m.get("type") in ("kv", "generic"):
            group, _, name = path.rstrip("/").rpartition("/")
            out.append({"mount": path, "group": group, "name": name, "description": m.get("description") or "",
                        "supported": (m.get("options") or {}).get("version") == "2"})
    return out


def _mount(v, mount):
    for m in mounts(v):
        if m["mount"] == mount:
            if not m["supported"]:
                raise AppError("%s is a version 1 engine, which this app doesn't change." % mount)
            return m
    raise AppError("There is no server %r that your token can see." % mount, 404)


def _list_all(v, ex, mount):
    names, folders = [], [""]
    while folders:
        results = ex.map(lambda f: (f, v.req("LIST", mount + "metadata/" + f, missing_ok=True)), folders)
        folders = []
        for folder, res in list(results):
            for key in ((res or {}).get("data") or {}).get("keys") or []:
                (folders if key.endswith("/") else names).append(folder + key)
    return sorted(names)


def _past(stamp):
    if not stamp:
        return False
    try:
        t = datetime.fromisoformat(re.sub(r"(\.\d{1,6})\d*", r"\1", stamp).replace("Z", "+00:00"))
        return t <= datetime.now(timezone.utc)
    except ValueError:
        return True


def _secret(v, mount, path):
    out = {"path": path, "location": mount + path, "fields": [], "version": 0, "deleted": False,
           "note": "", "updated": "", "problem": ""}
    try:
        meta = v.req("GET", mount + "metadata/" + path)["data"]
    except VaultError as e:
        out["problem"] = e.message
        return out
    custom = meta.get("custom_metadata") or {}
    out["version"], out["updated"] = meta.get("current_version", 0), meta.get("updated_time", "")
    out["note"] = custom.get(NOTE, "")
    current = (meta.get("versions") or {}).get(str(out["version"])) or {}
    out["destroyed"] = bool(current.get("destroyed"))
    out["deleted"] = out["destroyed"] or _past(current.get("deletion_time"))
    if out["deleted"] or not out["version"]:
        return out
    try:
        keys = sorted((v.req("GET", mount + "subkeys/" + path)["data"].get("subkeys") or {}))
    except VaultError as e:
        out["problem"] = e.message
        return out
    for name in keys:
        src, binary = custom.get(SRC + name, ""), custom.get(ENC + name) == "base64"
        out["fields"].append({"name": name, "source": src, "binary": binary,
                              "commands": commands.build(mount + path, name, len(keys) == 1, src, binary)})
    return out


def _policy_texts(v, ex):
    """[(name, (text, problem))] for every policy."""
    names = sorted((v.req("LIST", "sys/policies/acl", missing_ok=True) or {"data": {}})["data"].get("keys") or [])
    return list(zip(names, ex.map(lambda n: _try(lambda: v.req("GET", "sys/policies/acl/" + n)["data"].get("policy", "")), names)))


def _policies(v, ex, servers):
    found = _policy_texts(v, ex)
    known = {m["mount"] + "data/" + s["path"]: s["location"] for m in servers for s in m["secrets"]}
    live = {m["mount"] + "data/" + s["path"] for m in servers for s in m["secrets"] if not s["deleted"]}
    prefixes = sorted((m["mount"] for m in servers), key=len, reverse=True)
    out = []
    for name, (text, problem) in found:
        text = text or ""
        p = policy_hcl.parse(text)
        item = {"name": name, "text": text, "builtin": name in BUILTIN, "made": _made(text), "editable": p.editable,
                "not_for_agents": policy_hcl.reaches_controls(p) if text or problem else "it's empty",
                "problem": problem or p.problem, "grants": [], "other": [], "covers": {}}
        merged = {}
        for r in p.rules:
            prefix = next((m for m in prefixes if r.path.startswith(m + "data/")), None)
            if r.exact and prefix and p.editable:
                g = merged.setdefault(r.path, {"location": prefix + r.path[len(prefix) + 5:], "caps": set(),
                                               "locked": False, "exists": r.path in live})
                g["caps"].update(r.caps)
                g["locked"] = g["locked"] or not r.simple
            else:
                item["other"].append({"path": r.path, "caps": r.caps, "text": r.text})
        for g in merged.values():
            g["caps"] = sorted(g["caps"])
            g["level"] = policy_hcl.level(g["caps"])
            item["grants"].append(g)
        for path, loc in known.items():
            caps = policy_hcl.capabilities(p, path)
            if caps:
                item["covers"][loc] = caps
        out.append(item)
    return out


def _try(fn):
    try:
        return fn(), ""
    except VaultError as e:
        return None, e.message


def overview(v: Vault):
    problems = []
    servers = mounts(v)
    with ThreadPoolExecutor(12) as ex:
        for m in servers:
            m["secrets"], m["problem"] = [], ""
            if not m["supported"]:
                m["problem"] = ("This is a version 1 engine. To manage it here, upgrade it with: "
                                "vault kv enable-versioning %s" % m["mount"])
                continue
            names, problem = _try(lambda m=m: _list_all(v, ex, m["mount"]))
            m["problem"] = problem
            m["secrets"] = list(ex.map(lambda n, m=m: _secret(v, m["mount"], n), names or []))
        policies, problem = _try(lambda: _policies(v, ex, servers))
        if problem:
            problems.append("Policies couldn't be loaded. " + problem)
    return {"servers": servers, "policies": policies or [], "problems": problems,
            "addr": v.addr, "admin": {"name": ADMIN_POLICY, "text": ADMIN_TEXT, "activity": ACTIVITY_TEXT}}


def health(v: Vault):
    """Is Vault there, set up and unsealed? Needs no token and changes nothing."""
    out = {"ok": False, "state": "down", "version": "", "entered": 0, "needed": 0}
    port = urlsplit(v.addr).port
    try:
        s = v.req("GET", "sys/seal-status", token=False)
    except VaultError as e:
        if e.status in (502, 503):
            return {**out, "problem": e.message}
        s = {}
    if not isinstance(s.get("sealed"), bool):
        return {**out, "state": "other", "problem": "Something answers on port %s, but it isn't Vault." % port}
    out.update(version=str(s.get("version", "")), entered=s.get("progress", 0), needed=s.get("t", 0))
    if not s.get("initialized"):
        return {**out, "state": "new", "problem": "Vault is running but hasn't been set up yet."}
    if s["sealed"]:
        return {**out, "state": "sealed", "problem": "Vault is sealed."}
    return {**out, "ok": True, "state": "ready", "problem": ""}


def whoami(v: Vault):
    d = v.req("GET", "auth/token/lookup-self")["data"]
    return {"name": d.get("display_name") or "token", "policies": d.get("policies") or [],
            "root": "root" in (d.get("policies") or []), "expires": d.get("expire_time") or "",
            "accessor": d.get("accessor", "")}


# ------------------------------------------------------------------ servers and secrets

def add_server(v, group="", name="", description=""):
    part = r"[A-Za-z0-9][A-Za-z0-9._\-]*"
    name = _clean(name, "server name", part, 64)
    path = (_clean(group, "group", part, 64) + "/" if group else "") + name
    v.req("POST", "sys/mounts/" + path, {"type": "kv", "options": {"version": "2"},
                                         "description": _one_line(description, "description", 200)})
    # A new version 2 engine answers "Upgrading" for a moment.
    for _ in range(40):
        try:
            v.req("LIST", path + "/metadata/", missing_ok=True)
            break
        except VaultError as e:
            if "pgrading" not in e.message:
                break
            threading.Event().wait(0.1)
    return {"mount": path + "/"}


def get_value(v, mount="", path="", field=""):
    _mount(v, mount)
    d = v.req("GET", mount + "data/" + secret_path(path))["data"]
    values = d.get("data") or {}
    if field not in values:
        raise AppError("There is no field %r in this secret." % field, 404)
    value = values[field]
    custom = (d.get("metadata") or {}).get("custom_metadata") or {}
    return {"value": value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False),
            "binary": custom.get(ENC + field) == "base64"}


def put(v, mount="", path="", fields=None, version=0, note=None):
    """Create a secret (version 0) or change some of its fields, keeping the rest.

    fields: {name: {"value": text} or {"file": base64, ...}, each with optional "source"}
    """
    _mount(v, mount)
    path = new_secret_path(path) if not version else secret_path(path)
    data, meta = {}, {}
    for name, f in _obj(fields, "fields").items():
        field_name(name, new=not version)
        _obj(f, "field value")
        binary = False
        if "file" in f:
            try:
                raw = base64.b64decode(f["file"], validate=True)
            except (ValueError, TypeError):
                raise AppError("The file didn't arrive intact. Try again.") from None
            try:
                data[name] = raw.decode("utf-8")
                binary = "\x00" in data[name]
            except UnicodeDecodeError:
                binary = True
            if binary:
                data[name] = base64.b64encode(raw).decode()
        elif isinstance(f.get("value"), str):
            data[name] = f["value"]
        else:
            raise AppError("Field %s has no value." % name)
        if data[name] == "":
            raise AppError("Field %s is empty." % name)
        meta[ENC + name] = "base64" if binary else None
        if "source" in f:
            meta[SRC + name] = _one_line(f["source"], "source file") or None
    if not data:
        raise AppError("Add at least one field.")
    if note is not None:
        meta[NOTE] = _one_line(note, "note") or None
    if version:
        res = v.req("PATCH", mount + "data/" + path, {"data": data, "options": {"cas": version}})
    else:
        try:
            res = v.req("POST", mount + "data/" + path, {"data": data, "options": {"cas": 0}})
        except VaultError as e:
            if e.status == 409:
                raise AppError("%s already exists. If you deleted it, restore it instead." % (mount + path), 409) from None
            raise
        meta = {k: x for k, x in meta.items() if x is not None}
    warning = _save_meta(v, mount, path, meta)
    return {"version": res["data"]["version"], "warning": warning}


def _save_meta(v, mount, path, meta, done="The value was saved, but its notes weren't."):
    if not meta:
        return ""
    try:
        v.req("PATCH", mount + "metadata/" + path, {"custom_metadata": meta})
        return ""
    except VaultError as e:
        return done + " " + e.message


def details(v, mount="", path="", note="", fields=None):
    """Change the note, source file and base64 marker. The values aren't touched."""
    _mount(v, mount)
    meta = {NOTE: _one_line(note, "note") or None}
    for name, f in _obj(fields or {}, "fields").items():
        field_name(name)
        meta[SRC + name] = _one_line(_obj(f, "field").get("source", ""), "source file") or None
        meta[ENC + name] = "base64" if f.get("binary") else None
    v.req("PATCH", mount + "metadata/" + secret_path(path), {"custom_metadata": meta})
    return {}


def remove_field(v, mount="", path="", field="", version=0):
    _mount(v, mount)
    path = secret_path(path)
    keys = v.req("GET", mount + "subkeys/" + path)["data"].get("subkeys") or {}
    if field not in keys:
        raise AppError("That field is already gone. Reload the page.", 409)
    if len(keys) == 1:
        raise AppError("This is the secret's only field. Delete the secret instead.")
    v.req("PATCH", mount + "data/" + path, {"data": {field: None}, "options": {"cas": version}})
    return {"warning": _save_meta(v, mount, path, {SRC + field: None, ENC + field: None})}


def rename_field(v, mount="", path="", field="", name="", version=0):
    """Rename a field in one step, so there is never a moment without it. The value stays inside this program."""
    _mount(v, mount)
    path, name = secret_path(path), field_name(name, new=True)
    now = v.req("GET", mount + "data/" + path)["data"]
    data, meta = now.get("data") or {}, now.get("metadata") or {}
    if meta.get("version") != version or field not in data:
        raise AppError("This secret changed since the page loaded. Reload and try again.", 409)
    if name in data:
        raise AppError("That's already its name." if name == field else "This secret already has a field called %s." % name)
    # A full write, not a patch: a patch would drop a null inside the value. The version check keeps it safe.
    res = v.req("POST", mount + "data/" + path, {"data": {name if k == field else k: x for k, x in data.items()},
                                                 "options": {"cas": version}})
    custom = meta.get("custom_metadata") or {}
    notes = {}
    for kind in (SRC, ENC):
        if kind + field in custom or kind + name in custom:
            notes.update({kind + name: custom.get(kind + field), kind + field: None})
    return {"version": res["data"]["version"], "warning": _save_meta(
        v, mount, path, notes, "The field was renamed, but its source file and file marker weren't moved along.")}


def delete(v, mount="", path=""):
    _mount(v, mount)
    v.req("DELETE", mount + "data/" + secret_path(path))
    return {}


def undelete(v, mount="", path="", version=0):
    _mount(v, mount)
    if not isinstance(version, int) or version < 1:
        raise AppError("Missing version.")
    v.req("POST", mount + "undelete/" + secret_path(path), {"versions": [version]})
    return {}


# ------------------------------------------------------------------ policies

def policy_name(value):
    if isinstance(value, str) and value in BUILTIN:
        raise AppError("%s is built into Vault, so this app doesn't change it." % value)
    return _clean(value, "policy name (use lowercase letters, digits, . _ -)", r"[a-z0-9][a-z0-9._\-]*", 128)


def _wanted(v, grants):
    """Turn {location: level} into [(mount, path, level)]."""
    by_len = sorted((m["mount"] for m in mounts(v)), key=len, reverse=True)
    out = []
    for location, lvl in _obj(grants, "secrets").items():
        mount = next((m for m in by_len if location.startswith(m)), None)
        if not mount:
            raise AppError("No server holds %s." % location)
        out.append((mount, secret_path(location[len(mount):]), lvl))
    return out


def policy_preview(v, text="", grants=None):
    """Work out the new text for a set of ticked secrets. Changes nothing."""
    try:
        return {"text": policy_hcl.edit(text or "", {m + "data/" + p: lvl for m, p, lvl in _wanted(v, grants)})}
    except policy_hcl.PolicyError as e:
        raise AppError(str(e)) from None


def _made(text):
    return MADE in (text or "").splitlines()


def _policy_text(v, name):
    res = v.req("GET", "sys/policies/acl/" + name, missing_ok=True)
    return None if res is None else res["data"].get("policy", "")


def policy_save(v, name="", text="", expected=None):
    """expected: the text the user started from, or None for a new policy."""
    name = policy_name(name)
    if not isinstance(text, str) or not text.strip():
        raise AppError("The policy is empty. Pick at least one secret.")
    now = _policy_text(v, name)
    if expected is None and now is not None:
        raise AppError("A policy called %s already exists. Pick another name." % name, 409)
    if expected is not None and now != expected:
        raise AppError("Someone changed this policy since the page loaded. Reload and try again.", 409)
    v.req("PUT", "sys/policies/acl/" + name, {"policy": text})
    return {"name": name}


def policy_delete(v, name="", expected=None):
    name = policy_name(name)
    if _policy_text(v, name) != expected:
        raise AppError("Someone changed this policy since the page loaded. Reload and try again.", 409)
    v.req("DELETE", "sys/policies/acl/" + name)
    return {}


def policy_cleanup(v, policies=None):
    """Delete policies the app made for tokens that are gone. policies: {name: the text the user saw}."""
    policies = _obj(policies, "policies")
    for name, text in policies.items():
        if not isinstance(text, str) or not _made(text):
            raise AppError("%s wasn't made by this app for a token, so it isn't deleted here." % name)
    tokens = token_list(v)
    if tokens["unreadable"]:
        raise AppError("Your token isn't allowed to look at every token, so the app can't tell which policies are unused. Nothing was deleted.", 403)
    used = {p for t in tokens["tokens"] for p in t["policies"]}
    deleted = []
    for name, text in policies.items():
        if name not in used:
            policy_delete(v, name, text)
            deleted.append(name)
    return {"deleted": deleted, "kept": [n for n in policies if n in used]}


# ------------------------------------------------------------------ tokens

AGENT_MAX = 24 * 3600


def _seconds(ttl):
    return sum(int(n) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[u] for n, u in re.findall(r"(\d+)([smhd])", ttl))


def _token_body(ttl, name, renewable, uses, agent):
    if not isinstance(uses, int) or uses < 0:
        raise AppError("The number of uses must be 0 or more.")
    body = {"ttl": _clean(ttl, "lifetime (use a form like 30m, 2h or 7d)", r"(\d{1,6}[smhd])+", 24),
            "display_name": _clean(name, "token name (use letters, digits, . _ -)", r"[A-Za-z0-9._\-]+", 64),
            "renewable": bool(renewable), "num_uses": uses, "meta": {"created_with": "vault-manager"}}
    if not re.search(r"[1-9]", ttl):
        raise AppError("The lifetime must be longer than zero.")
    if agent:
        if _seconds(ttl) > AGENT_MAX:
            raise AppError("A token for an AI agent can last 24 hours at most.")
        body["renewable"] = False
        body["explicit_max_ttl"] = ttl
        body["meta"]["for"] = AGENT
    return body


def _token_issue(v, body, policies):
    # Orphan: it keeps working after the token you signed in with expires.
    res = v.req("POST", "auth/token/create-orphan", {**body, "policies": policies})
    a = res["auth"]
    if not body["num_uses"]:
        # One harmless request with it, so Vault's log ties the token's fingerprint to its name. Without this, a token that is
        # first tried after it expired couldn't be recognised. Skipped when uses are counted.
        _try(lambda: Vault(v.addr, a["client_token"], v._cafile, v._on_request).req("GET", "auth/token/lookup-self"))
    return {"token": a["client_token"], "accessor": a["accessor"], "seconds": a["lease_duration"],
            "policies": a["policies"], "warnings": res.get("warnings") or []}


def token_create(v, policies=None, ttl="", name="", renewable=True, uses=0, agent=False):
    if not isinstance(policies, list) or not policies:
        raise AppError("Pick at least one policy.")
    known = v.req("LIST", "sys/policies/acl")["data"]["keys"]
    for p in policies:
        if p == "root":
            raise AppError("This app doesn't create root tokens.")
        if p not in known:
            raise AppError("There is no policy called %s." % p)
    body = _token_body(ttl, name, renewable, uses, agent)
    for p in policies if agent else ():
        why = policy_hcl.reaches_controls(policy_hcl.parse(_policy_text(v, p) or ""))
        if why:
            raise AppError("%s can't go to an AI agent, because %s." % (p, why))
    return _token_issue(v, body, policies)


def _only_grants(text):
    """{request path: capabilities} if the policy holds nothing but plain rules, otherwise None."""
    p = policy_hcl.parse(text)
    if not p.editable or not all(r.managed for r in p.rules):
        return None
    out = {}
    for r in p.rules:
        out.setdefault(r.path, set()).update(r.caps)
    return out


def _made_name(wanted, taken):
    """A readable name such as my-app-signing-key-read."""
    mount, path, _ = min(wanted)
    slug = lambda s: re.sub(r"[^a-z0-9._]+", "-", s.lower()).strip("-._")
    base = "-".join(p for p in (slug(mount.rstrip("/").split("/")[-1]), slug(path.split("/")[-1])) if p)[:80].strip("-._") or "secret"
    if len(wanted) > 1:
        base += "-and-%d-more" % (len(wanted) - 1)
    levels = {lvl for _, _, lvl in wanted}
    base += "-" + (levels.pop() if len(levels) == 1 else "mixed")
    name, n = base, 1
    while name in taken:
        n += 1
        name = "%s-%d" % (base, n)
    return name


def token_plan(v, grants=None):
    """Which policy a token for just these secrets needs. Changes nothing.

    A token only gets access through a policy. If one already gives exactly this
    access and nothing else it is reused, otherwise this says what to create."""
    wanted = _wanted(v, grants)
    if not wanted:
        raise AppError("Pick at least one secret.")
    if any(lvl not in policy_hcl.LEVELS for _, _, lvl in wanted):
        raise AppError("Choose Read or Read + write for each secret.")
    text = MADE_TEXT + policy_preview(v, "", grants)["text"]
    want = {m + "data/" + p: set(policy_hcl.LEVELS[lvl]) for m, p, lvl in wanted}
    with ThreadPoolExecutor(12) as ex:
        found = _policy_texts(v, ex)
    same = [(not _made(t), n, t) for n, (t, _) in found if t and n not in BUILTIN and _only_grants(t) == want]
    if same:
        _, name, text = min(same)  # one the app made comes first
        return {"name": name, "text": text, "exists": True}
    return {"name": _made_name(wanted, {n for n, _ in found}), "text": text, "exists": False}


def token_for_secrets(v, grants=None, plan=None, ttl="", name="", renewable=True, uses=0, agent=False):
    """Create a token for just these secrets, making its policy first if there isn't one.

    plan: what token_plan returned and the user looked at."""
    body = _token_body(ttl, name, renewable, uses, agent)
    now = token_plan(v, grants)  # holds nothing but these secrets, so an agent can have it
    if now != plan:
        raise AppError("Your policies changed since you looked at this. Go back and review it again.", 409)
    if not now["exists"]:
        policy_save(v, now["name"], now["text"])
    try:
        return {**_token_issue(v, body, [now["name"]]), "policy": now["name"]}
    except Exception:
        if not now["exists"]:
            _try(lambda: policy_delete(v, now["name"], now["text"]))  # don't leave a policy nothing uses
        raise


def token_list(v):
    keys = (v.req("LIST", "auth/token/accessors", missing_ok=True) or {"data": {}})["data"].get("keys") or []
    me = whoami(v)["accessor"]

    def look(accessor):
        try:
            d = v.req("POST", "auth/token/lookup-accessor", {"accessor": accessor})["data"]
        except VaultError as e:
            if e.status == 403:
                return False  # it exists, but we may not look at it
            if e.status == 404 or "invalid accessor" in e.message:
                return None  # expired while we were listing
            raise
        return {"accessor": accessor, "name": re.sub(r"^token-", "", d.get("display_name") or "token"),
                "policies": d.get("policies") or [], "created": d.get("creation_time") or 0,
                "expires": d.get("expire_time") or "", "uses": d.get("num_uses") or 0,
                "mine": accessor == me, "app": (d.get("meta") or {}).get("created_with") == "vault-manager",
                "agent": (d.get("meta") or {}).get("for") == AGENT}

    with ThreadPoolExecutor(12) as ex:
        found = list(ex.map(look, keys))
    return {"tokens": sorted((t for t in found if t), key=lambda t: -t["created"]), "unreadable": found.count(False)}


def token_revoke(v, accessor=""):
    accessor = _clean(accessor, "token", r"[A-Za-z0-9._\-]+", 128)
    if accessor == whoami(v)["accessor"]:
        raise AppError("That's the token you're signed in with. Sign out instead.")
    v.req("POST", "auth/token/revoke-accessor", {"accessor": accessor})
    return {}
