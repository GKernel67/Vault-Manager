"""Build the copyable `vault kv` commands for PowerShell and bash."""
from __future__ import annotations

import re

_PLAIN = re.compile(r"^[A-Za-z0-9_./:\\-]+$")
_HOME = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)(?=[/\\]|$)", re.I)


def _ps(s: str) -> str:
    return s if _PLAIN.match(s) else "'" + s.replace("'", "''") + "'"


def _sh(s: str) -> str:
    return s if _PLAIN.match(s) and "\\" not in s else "'" + s.replace("'", "'\\''") + "'"


def _source(src: str, shell: str) -> str:
    """Quote a file path, keeping a leading home folder expandable."""
    m = _HOME.match(src)
    rest = src[m.end():] if m else src
    if shell == "bash":
        quoted = _sh(rest) if rest else ""
        if not m:
            return quoted
        return ("$HOME" if quoted == rest else '"$HOME"') + quoted
    if _PLAIN.match(rest or "/"):
        return ("$HOME" if m else "") + rest
    # Inside double quotes PowerShell expands `, $ and "
    return '"' + ("$HOME" if m else "") + re.sub(r'([`$"])', r"`\1", rest) + '"'


def build(location: str, field: str, only_field: bool, source: str, binary: bool) -> dict:
    # `kv put` replaces the whole secret, so a secret with more fields uses `kv patch`.
    verb = "put" if only_field else "patch"
    out = {}

    loc, fld = _ps(location), _ps(field)
    # PowerShell can split an unquoted -field=a.b at the dot
    flag = "-field=" + field
    get = "vault kv get %s %s" % (flag if re.fullmatch(r"[\w=-]+", flag) else "'%s'" % flag.replace("'", "''"), loc)
    if binary:
        src = _source(source, "ps") if source else "(Read-Host 'File path')"
        put = "$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes(%s)); vault kv %s %s \"%s=$b64\"" % (
            src if src.startswith(('"', "(")) else '"%s"' % src, verb, loc, field.replace('"', '`"').replace("$", "`$"))
        get = "[IO.File]::WriteAllBytes(\"$PWD/%s\", [Convert]::FromBase64String((%s)))" % (
            re.sub(r"[^\w.\-]", "_", _file_name(location, field, source)), get)
    elif source:
        put = "vault kv %s %s %s=@%s" % (verb, loc, fld, _source(source, "ps"))
    else:
        put = "vault kv %s %s \"%s=$(Read-Host '%s')\"" % (
            verb, loc, field.replace("$", "`$"), field.replace("'", "''"))
    out["powershell"] = {"put": put, "get": get}

    loc, fld = _sh(location), _sh(field)
    get = "vault kv get -field=%s %s" % (fld, loc)
    if binary:
        src = _source(source, "bash") if source else '"$FILE"'
        put = "base64 -w0 %s | vault kv %s %s %s=-" % (src, verb, loc, fld)
        if not source:
            put = "read -rp 'File path: ' FILE; " + put
        get += " | base64 -d > " + _sh(re.sub(r"[^\w.\-]", "_", _file_name(location, field, source)))
    elif source:
        put = "vault kv %s %s %s=@%s" % (verb, loc, fld, _source(source, "bash"))
    else:
        put = "read -rsp %s V; printf %%s \"$V\" | vault kv %s %s %s=-; unset V" % (
            _sh(field + ": "), verb, loc, fld)
    out["bash"] = {"put": put, "get": get}
    return out


def _file_name(location: str, field: str, source: str) -> str:
    if source:
        return re.split(r"[/\\]", source.rstrip("/\\"))[-1] or field
    name = location.rsplit("/", 1)[-1]
    return name if field in ("key", "value") else name + "." + field
