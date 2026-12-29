"""Read and edit Vault policies without disturbing the parts we don't manage.

The picker in the UI only manages "simple" rules: one exact path (no wildcards)
whose block holds nothing but `capabilities = [...]`. Every other byte of a
policy (comments, wildcard rules, parameters, other engines) is left as it is.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

LEVELS = {
    "read": ["read"],
    "write": ["create", "read", "update", "patch"],
}
# The pre-capabilities syntax, e.g. policy = "read"
LEGACY = {
    "deny": ["deny"],
    "read": ["read", "list"],
    "write": ["create", "read", "update", "delete", "list"],
    "sudo": ["create", "read", "update", "delete", "list", "sudo"],
}


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    path: str
    caps: list
    simple: bool
    start: int = 0
    end: int = 0
    text: str = ""

    @property
    def exact(self) -> bool:
        return not (self.path.endswith("*") or "+" in self.path.split("/") or "{{" in self.path)

    @property
    def managed(self) -> bool:
        return self.simple and self.exact


@dataclass
class Policy:
    rules: list = field(default_factory=list)
    editable: bool = True
    problem: str = ""


# ---------------------------------------------------------------- tokenizer

_IDENT = re.compile(r"[A-Za-z_][\w.\-]*")
_NUMBER = re.compile(r"-?\d[\w.]*")
_HEREDOC = re.compile(r"<<-?([A-Za-z_]\w*)\r?\n")


def _tokens(text: str):
    """Yield (kind, value, start, end). Kinds: ident, str, num, punct, heredoc."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace() or c == "\ufeff":
            i += 1
        elif c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise PolicyError("a /* comment is never closed")
            i = j + 2
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\n":
                    raise PolicyError("a quoted string is never closed")
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise PolicyError("a quoted string is never closed")
            raw = text[i : j + 1]
            try:
                value = json.loads(raw)
            except ValueError:
                raise PolicyError("unsupported escape in " + raw) from None
            yield "str", value, i, j + 1
            i = j + 1
        elif c in "{}[]=,:":
            yield "punct", c, i, i + 1
            i += 1
        elif text.startswith("<<", i):
            m = _HEREDOC.match(text, i)
            if not m:
                raise PolicyError("unsupported heredoc")
            close = re.compile(r"^[ \t]*" + re.escape(m[1]) + r"[ \t]*\r?$", re.M).search(text, m.end())
            if not close:
                raise PolicyError("a heredoc is never closed")
            yield "heredoc", text[m.end() : close.start()], i, close.end()
            i = close.end()
        else:
            m = _IDENT.match(text, i)
            kind = "ident"
            if not m:
                m, kind = _NUMBER.match(text, i), "num"
            if not m:
                raise PolicyError("unexpected character %r" % c)
            yield kind, m[0], i, m.end()
            i = m.end()


def _string_list(toks, i):
    """Parse [ "a", "b" ] at toks[i]; return (values, next index) or (None, i)."""
    if i >= len(toks) or toks[i][1] != "[" or toks[i][0] != "punct":
        return None, i
    out, i, want_value = [], i + 1, True
    while i < len(toks):
        kind, value = toks[i][0], toks[i][1]
        if kind == "punct" and value == "]":
            return out, i + 1
        if want_value and kind == "str":
            out.append(value)
        elif not want_value and kind == "punct" and value == ",":
            pass
        else:
            return None, i
        want_value = not want_value
        i += 1
    return None, i


def _body(toks):
    """Return (capabilities, simple) for the tokens inside a path block."""
    caps, simple, depth, i = [], True, 0, 0
    found = False
    while i < len(toks):
        kind, value = toks[i][0], toks[i][1]
        if depth == 0 and kind in ("ident", "str") and i + 1 < len(toks) and toks[i + 1][1] == "=":
            if value == "capabilities":
                got, j = _string_list(toks, i + 2)
                if got is not None:
                    simple = simple and not found
                    caps, found, i = caps + got, True, j
                    continue
            elif value == "policy" and i + 2 < len(toks) and toks[i + 2][0] == "str":
                caps, simple, i = caps + LEGACY.get(toks[i + 2][1], []), False, i + 3
                continue
        simple = False
        if kind == "punct":
            depth += {"{": 1, "[": 1, "}": -1, "]": -1}.get(value, 0)
        i += 1
    return caps, simple and found


def parse(text: str) -> Policy:
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{"):
        return _parse_json(text)
    try:
        toks = list(_tokens(text))
        rules, i = [], 0
        while i < len(toks):
            kind, value, start, _ = toks[i]
            if kind in ("ident", "str") and value == "path" and i + 2 < len(toks) and toks[i + 1][0] == "str" \
                    and toks[i + 2][1] == "{" and toks[i + 2][0] == "punct":
                j = _close(toks, i + 2)
                caps, simple = _body(toks[i + 3 : j])
                end = toks[j][3]
                rules.append(Rule(toks[i + 1][1], caps, simple, start, end, text[start:end]))
                i = j + 1
            elif kind in ("ident", "str") and i + 2 < len(toks) and toks[i + 1][1] == "=" \
                    and value != "path" and toks[i + 2][0] in ("str", "num", "ident", "heredoc"):
                i += 3  # e.g. name = "..."
            else:
                raise PolicyError("unrecognised syntax near %r" % text[start : start + 20])
        return Policy(rules)
    except PolicyError as e:
        return Policy([], False, str(e))


def _close(toks, i):
    depth = 0
    for j in range(i, len(toks)):
        if toks[j][0] == "punct":
            depth += {"{": 1, "}": -1}.get(toks[j][1], 0)
            if depth == 0:
                return j
    raise PolicyError("a { is never closed")


def _parse_json(text: str) -> Policy:
    try:
        paths = json.loads(text.lstrip("\ufeff")).get("path", {})
        blocks = paths if isinstance(paths, list) else [paths]
        rules = []
        for block in blocks:
            for path, body in block.items():
                body = body[0] if isinstance(body, list) else body
                rules.append(Rule(path, list(body.get("capabilities", [])), False,
                                  text=json.dumps({path: body}, indent=2)))
        return Policy(rules, False, "it is written as JSON")
    except (ValueError, AttributeError, IndexError, TypeError):
        return Policy([], False, "it could not be read")


# ------------------------------------------------------------ what a path allows

def _split(pattern):
    glob = pattern.endswith("*")
    return (pattern[:-1] if glob else pattern).split("/"), glob


def matches(pattern: str, path: str) -> bool:
    parts, glob = _split(pattern)
    xs = path.split("/")
    if len(xs) < len(parts) or (not glob and len(xs) != len(parts)):
        return False
    last = len(parts) - 1
    for i, part in enumerate(parts):
        if part == "+":
            continue
        if glob and i == last:
            if not xs[i].startswith(part):
                return False
        elif xs[i] != part:
            return False
    return True


def _priority(pattern: str):
    """Vault uses only the most specific matching pattern; the highest key wins."""
    parts, glob = _split(pattern)
    plus = parts.count("+")
    if not glob and not plus:
        return (1, 0, 0, 0, 0, "")
    first = len(pattern) - 1 if glob else len(pattern)
    if plus:
        first = min(first, len("/".join(parts[: parts.index("+")])) + (1 if parts.index("+") else 0))
    return (0, first, 0 if glob else 1, -plus, len(pattern), pattern)


def capabilities(policy: Policy, path: str) -> list:
    """Capabilities this policy alone gives on one request path."""
    hits = [r for r in policy.rules if matches(r.path, path)]
    if not hits:
        return []
    best = max(_priority(r.path) for r in hits)
    caps = sorted({c for r in hits if _priority(r.path) == best for c in r.caps})
    return [] if "deny" in caps else caps


# The parts of Vault that decide who can do what. An AI agent must never be able to change them.
CONTROLS = {
    "sys/policies": "policies", "sys/policy": "policies", "auth": "tokens and sign-in methods", "sys/auth": "sign-in methods",
    "identity": "identities", "sys/mounts": "servers", "sys/remount": "servers", "sys/audit": "the audit log",
    "sys/config": "Vault's settings", "sys/plugins": "plugins", "sys/namespaces": "namespaces", "sys/leases": "other tokens' access",
    "sys/seal": "the seal", "sys/step-down": "the seal", "sys/unseal": "the seal", "sys/init": "the seal",
    "sys/generate-root": "the root token", "sys/rekey": "the unseal keys", "sys/rotate": "the encryption key",
    "sys/raw": "the raw storage", "sys/storage": "the raw storage",
}
OWN_TOKEN = {"auth/token/" + x for x in ("lookup-self", "renew-self", "revoke-self")}


def _reaches(pattern: str, area: str) -> bool:
    """Can this rule's path match anything at or below the area?"""
    parts, glob = _split(pattern)
    for i, want in enumerate(area.split("/")):
        if i >= len(parts):
            return False
        if glob and i == len(parts) - 1:
            return want.startswith(parts[i])
        if parts[i] not in ("+", want):
            return False
    return True


def reaches_controls(policy: Policy) -> str:
    """Why this policy is too powerful for an AI agent, or "" if it only opens secrets."""
    if not policy.rules:
        return policy.problem or "it holds no rules this app can check"
    for r in policy.rules:
        if "{{" in r.path:
            return "it has a templated path, which this app can't check"
        if "deny" in r.caps or not set(r.caps) & {"create", "update", "patch", "delete", "sudo"} or r.path in OWN_TOKEN:
            continue
        for area, what in CONTROLS.items():
            if _reaches(r.path, area):
                return "it can change %s" % what
    return ""


def level(caps) -> str:
    for name, wanted in LEVELS.items():
        if set(caps) == set(wanted):
            return name
    return "custom"


# ------------------------------------------------------------------- editing

def quote(path: str) -> str:
    if any(ord(c) < 32 for c in path) or "*" in path or "+" in path.split("/") or "{{" in path or "${" in path:
        raise PolicyError("%r has characters the picker can't put in a policy safely. Edit the policy as text." % path)
    return json.dumps(path, ensure_ascii=False)


def block(path: str, caps) -> str:
    return "path %s {\n  capabilities = [%s]\n}" % (quote(path), ", ".join('"%s"' % c for c in caps))


def edit(text: str, wanted: dict) -> str:
    """Return the policy text with its managed rules changed to `wanted`.

    wanted maps a request path to "read", "write" or "keep". Managed paths that
    are missing from it are removed.
    """
    policy = parse(text)
    if not policy.editable:
        raise PolicyError("The picker can't edit this policy because %s. Edit it as text." % policy.problem)
    for path, lvl in wanted.items():
        if lvl not in ("read", "write", "keep"):
            raise PolicyError("Unknown access level %r" % lvl)

    locked = {r.path for r in policy.rules if r.exact and not r.simple}
    current: dict = {}
    for r in policy.rules:
        if r.managed:
            current.setdefault(r.path, []).append(r)

    changes = []  # (start, end, replacement)
    for path, rules in current.items():
        lvl = wanted.get(path)
        have = {c for r in rules for c in r.caps}
        if lvl == "keep" or (lvl and have == set(LEVELS[lvl])):
            continue
        for k, r in enumerate(rules):
            if lvl and k == 0:
                changes.append((r.start, r.end, block(path, LEVELS[lvl])))
            else:
                changes.append((r.start, _past_blank(text, r.end), ""))
    out = text
    for start, end, new in sorted(changes, reverse=True):
        out = out[:start] + new + out[end:]

    added = []
    for path, lvl in wanted.items():
        if path in current:
            continue
        if path in locked:
            raise PolicyError("%s already has a hand-written rule in this policy. Edit it as text." % path)
        if lvl == "keep":
            raise PolicyError("%s is not in this policy any more. Reload and try again." % path)
        added.append(block(path, LEVELS[lvl]))
    if added:
        out = (out.rstrip() + "\n\n" if out.strip() else "") + "\n\n".join(added) + "\n"

    _check(policy, parse(out), wanted, current)
    return out


def _past_blank(text, i):
    """Swallow the rest of a removed block's line, plus one blank line."""
    m = re.compile(r"[ \t]*\r?\n(?:[ \t]*\r?\n)?").match(text, i)
    return m.end() if m else i


def _check(before, after, wanted, current):
    """Refuse to hand back a policy that doesn't say exactly what was asked."""
    def others(p):
        return [(r.path, r.text) for r in p.rules if not r.managed]

    got: dict = {}
    for r in after.rules:
        if r.managed:
            got.setdefault(r.path, set()).update(r.caps)
    want = {p: ({c for r in current[p] for c in r.caps} if lvl == "keep" else set(LEVELS[lvl]))
            for p, lvl in wanted.items()}
    if not after.editable or got != want or others(before) != others(after):
        raise PolicyError("The edited policy didn't come out as expected, so nothing was changed. Edit it as text.")
