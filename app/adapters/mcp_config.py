"""Derive MCP-pack assessment inputs from an MCP client configuration
(``.mcp.json``, ``claude_desktop_config.json``, ``~/.claude.json``).

One input per configured server, carrying ``extensions.mcp`` facts for the
``mcp`` Update Pack. A fact is filled in only when the configuration
establishes it; everything else stays ``null`` (= not stated) so the
assessment asks for it instead of guessing. In particular, what the CLIENT
sends or connects to is not taken as a property of the SERVER: an
Authorization header does not prove the server requires authentication, and
connecting via 127.0.0.1 does not prove the server listens only there.

Secrets: environment values, header values, URL userinfo/query and
arguments are inspected only to decide ``secrets_in_config``. Detection can
prove presence, never absence, so the fact is ``true`` when a credential is
found and ``null`` otherwise (likewise ``token_scope`` is never claimed to be
"none"). No value from the configuration - secret or not, other than server
names - is ever written, printed, or placed in an error message.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qsl, urlsplit

MAX_CONFIG_BYTES = 20_000_000
# A 20 MB config can declare a very large number of servers. Even with the
# per-base suffix counter below, bound the count so a single config cannot turn
# into an unbounded amount of per-server scanning/allocation work (Codex
# 2026-10-22, finding 3).
MAX_SERVERS = 10_000

FACT_KEYS = (
    "transport",
    "bind_scope",
    "auth_required",
    "shell_exec",
    "per_call_approval",
    "fs_scope",
    "sandboxed",
    "ingests_untrusted_content",
    "can_write",
    "can_send",
    "third_party",
    "tool_descriptions_reviewed",
    "secrets_in_config",
    "token_scope",
    "version_pinned",
)

_SECRET_NAME = r"(?i)(key|token|secret|passw|pat\b|credential|auth|cookie|session|sig)"
_ENV_REFERENCE = r"^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$"
_SECRET_FLAG = r"(?i)--?(api[-_]?key|token|secret|password|auth)(?P<eq>=(?P<value>.*))?"
_TOKEN_PREFIX = r"^(sk-|ghp_|gho_|github_pat_|xox[bpas]-|AKIA|AIza)"
# Plain registry specs only. Aliases (`name@npm:other`), URLs, git and path
# specs change what is actually installed, so they are not identified at all
# (Codex re-review F08).
_NPM_SPEC = (
    r"^(?P<name>(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)"
    r"(@(?P<version>\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?|[a-z][a-z0-9-]*|[\^~]\S+))?$"
)
_EXACT_SEMVER = r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$"
_PY_SPEC = (
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9,._-]+\])?"
    r"(?P<rest>((==|>=|<=|~=|!=|>|<)\d[0-9.*]*)(,(==|>=|<=|~=|!=|>|<)\d[0-9.*]*)*)?$"
)
_EXACT_PY = r"^==\d+(\.\d+)*$"
_ASSIGNMENT = r"^(?P<name>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>.*)$"
# A URL with userinfo (``scheme://user:pass@``) is detected linearly by
# ``_has_url_userinfo`` instead of a regex; see its docstring for why.
_DIGEST_IMAGE = r"^[^@\s]+@sha256:[0-9a-f]{64}$"


@dataclass(frozen=True)
class _Profile:
    shell_exec: bool | None = None
    can_write: bool | None = None
    can_send: bool | None = None
    ingests_untrusted_content: bool | None = None
    touches_fs: bool = False  # positional arguments are the allowed paths


# Capabilities of well-known servers, by exact (ecosystem, package) identity.
# Anything else keeps its capabilities unknown.
_KNOWN: dict[tuple[str, str], _Profile] = {
    ("npm", "@modelcontextprotocol/server-filesystem"): _Profile(False, True, False, None, True),
    ("npm", "@modelcontextprotocol/server-github"): _Profile(False, True, True, True),
    ("npm", "@modelcontextprotocol/server-gitlab"): _Profile(False, True, True, True),
    ("npm", "@modelcontextprotocol/server-slack"): _Profile(False, True, True, True),
    # a browser can submit forms and change state on the sites it visits
    ("npm", "@modelcontextprotocol/server-puppeteer"): _Profile(False, True, True, True),
    ("npm", "@modelcontextprotocol/server-brave-search"): _Profile(False, False, True, True),
    # what is stored may itself have come from outside content
    ("npm", "@modelcontextprotocol/server-memory"): _Profile(False, True, False, None),
    ("npm", "@playwright/mcp"): _Profile(False, True, True, True),
    ("npm", "@wonderwhy-er/desktop-commander"): _Profile(True, True, True, None, True),
    ("pypi", "mcp-server-fetch"): _Profile(False, False, True, True),
    ("pypi", "mcp-server-git"): _Profile(False, True, False, None, True),
    ("pypi", "mcp-server-time"): _Profile(False, False, False, False),
}
# Reference servers published by the MCP project itself.
_FIRST_PARTY_NPM_SCOPE = "@modelcontextprotocol/"
_FIRST_PARTY_PYPI = {"mcp-server-fetch", "mcp-server-git", "mcp-server-time"}

_NPX_SAFE_FLAGS = {"-y", "--yes", "-q", "--quiet"}
_UVX_SAFE_FLAGS = {"-q", "--quiet"}
_AUTH_SCHEME = r"(?i)^(bearer|basic|token|bot)\s+"

# docker/podman `run` options that take a separate value argument.
_VALUE_FLAGS = {
    "-v", "--volume", "-e", "--env", "--env-file", "--name", "--network", "--net", "-p",
    "--publish", "--mount", "-w", "--workdir", "-u", "--user", "--entrypoint", "-h",
    "--hostname", "--add-host", "--cap-add", "--cap-drop", "--security-opt", "--device",
    "-l", "--label", "--pid", "--ipc", "--uts", "--userns", "-m", "--memory", "--cpus",
    "--platform", "--pull", "--restart", "--log-driver", "--tmpfs", "--ulimit",
    "--group-add", "--dns", "--runtime", "--volumes-from", "--cgroupns",
}


_HOST_NAMESPACE_FLAGS = ("--network", "--net", "--pid", "--ipc", "--uts", "--userns", "--cgroupns")
# Capabilities that break container isolation (compared without the CAP_ prefix,
# case-insensitively; Antigravity ADV-02). Any other --cap-add is not proven
# safe, so the container is then reported as unknown, never as sandboxed.
_ESCAPE_CAPS = frozenset({
    "ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT", "SYS_TIME",
    "DAC_READ_SEARCH", "DAC_OVERRIDE", "BPF", "PERFMON", "NET_ADMIN", "NET_RAW", "MKNOD",
    "SYSLOG", "MAC_ADMIN", "MAC_OVERRIDE", "LINUX_IMMUTABLE", "SETFCAP",
})
# --security-opt values that only tighten isolation; anything else is unknown.
_TIGHTENING_SECURITY_OPTS = frozenset(
    {"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"}
)
# Host paths whose mount (or exposure to a filesystem server) reaches system
# state or credentials (Antigravity ADV-02).
_SYSTEM_ROOTS = ("/etc", "/proc", "/sys", "/dev", "/var", "/run", "/boot", "/root")
# docker/podman `run` options that take no value.
_BOOL_FLAGS = {
    "-i", "-t", "-d", "-q", "--rm", "--interactive", "--tty", "--detach", "--init",
    "--read-only", "--privileged", "--quiet", "--no-healthcheck",
}


class ConfigError(ValueError):
    """The file is not a readable MCP client configuration. Messages never
    contain configuration values."""


def _scalar(s: str, what: str) -> str:
    """Reject a string JSON accepted but UTF-8 cannot encode - a lone
    surrogate such as ``"\\ud800"``. Such a key later reached
    ``project_id()``'s ``encode("utf-8")`` (and YAML dumping) and escaped as an
    uncaught ``UnicodeEncodeError``; the CLI only caught ``UnicodeDecodeError``
    (Codex 2026-10-22, finding 5). The message never echoes the value."""
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise ConfigError(f"{what} contains invalid Unicode characters") from None
    return s


def _has_url_userinfo(s: str) -> bool:
    """Linear-time test for the ``scheme://user:pass@`` shape that
    ``_URL_USERINFO`` matched. The unanchored regex retried the scheme part at
    every offset, so one long alphabetic ``args``/``env`` value drove
    ``skos scan mcp`` into O(n^2) (Codex 2026-10-22, MEDIUM). This finds the
    same shape in a single left-to-right pass.

    Semantics of the old pattern ``[A-Za-z][A-Za-z0-9+.-]*://[^/@\\s]+:[^/@\\s]*@``:
    a scheme (letter, then scheme chars) immediately before ``://``, then an
    authority of non-``/@``/non-space characters that contains a ``:`` (with at
    least one character before it) and ends at ``@``."""
    start = 0
    n = len(s)
    while True:
        sep = s.find("://", start)
        if sep < 0:
            return False
        # A scheme is the maximal run of ASCII [A-Za-z0-9+.-] ending at "://".
        # It is valid iff it contains at least one ASCII letter (re.search may
        # begin the match at that letter, e.g. the "ftp" in "1ftp://"). Match
        # the regex's ASCII character class exactly, not Unicode isalnum().
        has_letter = False
        i = sep
        while i > 0:
            c = s[i - 1]
            if c in "+.-" or (c.isascii() and c.isalnum()):
                has_letter = has_letter or (c.isascii() and c.isalpha())
                i -= 1
            else:
                break
        if has_letter:
            # Authority: [^/@\s]+ ':' [^/@\s]* '@'
            j = sep + 3
            k = j
            colon_at = -1
            while k < n:
                c = s[k]
                if c == "@":
                    if colon_at > j:  # >=1 char before the first ':'
                        return True
                    break
                if c == "/" or c.isspace():
                    break
                if c == ":" and colon_at < 0:
                    colon_at = k
                k += 1
        start = sep + 3


@dataclass
class ServerScan:
    name: str  # file-safe, unique stem for this scan's outputs
    package: str | None
    facts: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    ecosystem: str | None = None  # "npm" / "pypi" when the package is identified
    server: str = ""  # the server's exact name in the config
    scope: str = "global"  # "global" or "project-<id>" (an opaque id, never the path)

    def unknown(self) -> list[str]:
        return [k for k in FACT_KEYS if self.facts.get(k) is None]


def _safe_name(raw: str, taken: set[str], counters: dict[str, int]) -> str:
    base = re.sub(r"[^A-Za-z0-9_.-]", "-", raw)[:48].strip("-.") or "server"
    if base not in taken:
        taken.add(base)
        return base
    # Resume suffix allocation from where this base left off instead of
    # rescanning from 2 every time: N servers that all truncate to the same
    # base used to cost O(N^2) (Codex 2026-10-22, finding 3).
    n = counters.get(base, 2)
    name = f"{base}-{n}"
    while name in taken:
        n += 1
        name = f"{base}-{n}"
    counters[base] = n + 1
    taken.add(name)
    return name


def _host_scope(host: str | None) -> str | None:
    """Where the server is reachable FROM, as far as the URL proves it."""
    if not host:
        return None
    if host == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "public"  # a DNS name: assume reachable unless shown otherwise
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10"):
        return "private"
    return "public"


def _is_literal_value(value: object) -> bool:
    """A non-empty value that is not just a ${VAR} reference (an auth scheme
    prefix such as "Bearer " is ignored: "Bearer ${TOKEN}" is a reference)."""
    if not isinstance(value, str):
        return False
    v = re.sub(_AUTH_SCHEME, "", value.strip())
    return v != "" and re.fullmatch(_ENV_REFERENCE, v) is None


def _is_literal_secret(name: str, value: object) -> bool:
    return re.search(_SECRET_NAME, name) is not None and _is_literal_value(value)


def _args_carry_secret(args: list[str]) -> tuple[bool, bool]:
    """(literal credential seen, credential-bearing argument seen).

    A literal is: a known token prefix; `--token=VALUE` / `--token VALUE` with
    a literal VALUE; NAME=VALUE with a credential-like NAME (docker -e, env
    assignments); or a URL with userinfo. `--token ${TOKEN}` is a reference,
    not a literal (Codex re-review F28)."""
    literal = mentioned = False
    for i, arg in enumerate(args):
        if re.search(_TOKEN_PREFIX, arg) or _has_url_userinfo(arg):
            literal = mentioned = True
            continue
        flag = re.fullmatch(_SECRET_FLAG, arg)
        if flag is not None:
            mentioned = True
            value = flag.group("value") if flag.group("eq") else (
                args[i + 1] if i + 1 < len(args) else None
            )
            literal = literal or _is_literal_value(value)
            continue
        m = re.fullmatch(_ASSIGNMENT, arg)
        if m is not None and re.search(_SECRET_NAME, m.group("name")):
            mentioned = True
            literal = literal or _is_literal_value(m.group("value"))
    return literal, mentioned


def _str_list(value: object, what: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, (str, int, float)) for v in value):
        raise ConfigError(f"{what} must be a list of strings")
    return [str(v) for v in value]


def _str_dict(value: object, what: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{what} must be an object")
    return {str(k): v for k, v in value.items()}


def _launcher(command: str, args: list[str]) -> tuple[str, str | None, list[str]]:
    """(ecosystem, package spec, arguments after the spec).

    ecosystem: "npm" / "pypi" / "container" / "" (a plain command)."""
    base = PurePosixPath(command).name
    rest = list(args)
    # `pnpm exec` / `yarn exec` run a LOCAL command: the name says nothing
    # about a registry package (Codex capgraph review G01). `dlx` fetches one.
    if base in ("pnpm", "yarn") and rest[:1] == ["dlx"]:
        base, rest = "npx", rest[1:]
    elif base in ("pnpm", "yarn") and rest[:1] == ["exec"]:
        return "npm", None, []
    # npm itself keeps parsing its options after the package unless they
    # follow `--` (a trailing --registry=... replaces what runs); npx inserts
    # that `--` before the first positional argument, so for npx the
    # arguments after the package belong to the server (Codex G01/G13).
    npm_exec = base == "npm" and rest[:1] == ["exec"]
    if npm_exec:
        base, rest = "npx", rest[1:]
    # Only the launcher options below are understood. Anything else - a
    # registry/index override, `-p/--from` naming a different package than
    # the executable, ... - can change what actually runs, so the package is
    # then not identified at all (Codex re-review F08).
    if base in ("npx", "bunx"):
        for i, arg in enumerate(rest):
            if arg in _NPX_SAFE_FLAGS:
                continue
            if arg.startswith("-"):
                return "npm", None, []
            after = rest[i + 1 :]
            if not npm_exec:
                return "npm", arg, after
            sep = after.index("--") if "--" in after else len(after)
            if any(a.startswith("-") for a in after[:sep]):
                return "npm", None, []
            return "npm", arg, after[:sep] + after[sep + 1 :]
        return "npm", None, []
    if base in ("uvx", "pipx"):
        if base == "pipx":
            if rest[:1] != ["run"]:
                return "pypi", None, []
            rest = rest[1:]
        for i, arg in enumerate(rest):
            if arg in _UVX_SAFE_FLAGS:
                continue
            if arg.startswith("-"):
                return "pypi", None, []
            return "pypi", arg, rest[i + 1 :]
        return "pypi", None, []
    if base in ("docker", "podman"):
        return "container", None, rest
    return "", None, rest


def _identity(ecosystem: str, spec: str) -> tuple[str | None, bool | None]:
    """(exact package name, pinned?) or (None, None) if the spec is not understood."""
    if ecosystem == "npm":
        m = re.fullmatch(_NPM_SPEC, spec)
        if m is None:
            return None, None
        version = m.group("version")
        return m.group("name"), bool(version) and re.fullmatch(_EXACT_SEMVER, version) is not None
    m = re.fullmatch(_PY_SPEC, spec)
    if m is None:
        return None, None
    rest = m.group("rest") or ""
    return m.group("name").lower(), re.fullmatch(_EXACT_PY, rest) is not None


def _container(args: list[str]) -> tuple[bool | None, bool | None, list[str]]:
    """(sandboxed, version_pinned, notes) for `docker|podman run ...`."""
    if args[:1] != ["run"]:
        return None, None, ["container command other than `run`: not analysed"]
    opts: list[tuple[str, str | None]] = []
    image: str | None = None
    unparsed: tuple[bool | None, bool | None, list[str]] = (
        None, None, ["container options not fully understood: not analysed"]
    )
    i = 1
    while i < len(args):
        arg = args[i]
        if arg.startswith("--"):
            flag, eq, value = arg.partition("=")
            if flag in _VALUE_FLAGS:
                if eq:
                    opts.append((flag, value))
                else:
                    opts.append((flag, args[i + 1] if i + 1 < len(args) else None))
                    i += 1
            elif flag in _BOOL_FLAGS and not eq:
                opts.append((flag, None))
            else:
                # An option we do not know may take a value; guessing would
                # misread the image or hide a mount (Codex re-review F09).
                return unparsed
            i += 1
            continue
        if arg.startswith("-") and len(arg) > 1:
            short = arg[:2]
            if short in _VALUE_FLAGS:
                if len(arg) > 2:  # attached value: -v/:/host, -eKEY=V
                    opts.append((short, arg[2:].lstrip("=")))
                else:
                    opts.append((short, args[i + 1] if i + 1 < len(args) else None))
                    i += 1
            elif all(f"-{c}" in _BOOL_FLAGS for c in arg[1:]):
                opts += [(f"-{c}", None) for c in arg[1:]]
            else:
                return unparsed
            i += 1
            continue
        image = arg
        break
    pinned = None if image is None else re.fullmatch(_DIGEST_IMAGE, image) is not None

    home = str(Path.home())
    dangerous = False
    unknown = False  # an option whose effect on isolation is not established
    mounts = False
    for flag, optval in opts:
        v = (optval or "").strip()
        lv = v.lower()
        cap = v.upper().removeprefix("CAP_")
        if (
            flag == "--privileged"
            or (flag in _HOST_NAMESPACE_FLAGS and lv == "host")
            or (flag == "--cap-add" and cap in _ESCAPE_CAPS)
            or (
                flag == "--security-opt"
                and ("unconfined" in lv or lv.replace(":", "=") == "label=disable")
            )
        ):
            dangerous = True
        elif (
            flag == "--cap-add"                              # not proven harmless
            # shares another container's namespace
            or (flag in _HOST_NAMESPACE_FLAGS and lv.startswith("container:"))
            or (flag == "--security-opt" and lv not in _TIGHTENING_SECURITY_OPTS)
            or (flag == "--runtime" and lv not in ("runc", "crun"))
            or flag in ("--group-add", "--userns")
        ):
            unknown = True
        elif flag in ("-v", "--volume", "--mount", "--device", "--volumes-from"):
            mounts = True
            src = v.split(":", 1)[0] if flag != "--mount" else ""
            if flag == "--mount":
                for part in v.split(","):
                    if part.startswith(("source=", "src=")):
                        src = part.split("=", 1)[1]
            # collapse a leading "//" first, as _fs_scope does (Antigravity ADV-02)
            norm = posixpath.normpath(re.sub(r"^/+", "/", src)) if src.startswith("/") else src
            if (
                norm in ("/", home, "/home", "/Users")
                or "docker.sock" in norm
                or _sensitive_host_path(norm, home)
            ):
                dangerous = True
    if dangerous:
        sandboxed: bool | None = False
    elif mounts or unknown:
        sandboxed = None  # isolation depends on what is mounted / on options not analysed
    else:
        sandboxed = True
    return sandboxed, pinned, []


def _sensitive_host_path(norm: str, home: str) -> bool:
    """A host path that holds system state or credentials: a system root
    (/etc, /proc, /var, /root, ...) or anything in it, or a dot-directory or
    dot-file directly in a home directory (~/.ssh, ~/.aws, ~/.config, ...)."""
    if any(norm == r or norm.startswith(r + "/") for r in _SYSTEM_ROOTS):
        return True
    homes = [home] + [m.group(0) for m in [re.match(r"/(home|Users)/[^/]+", norm)] if m]
    return any(norm.startswith(h + "/.") for h in homes)


def _fs_scope(paths: list[str]) -> str | None:
    """Scope of the positional path arguments of a filesystem-style server:
    "root" or "home" when a path is a known system root, home directory or
    credential location; None (unknown) otherwise - the config cannot prove
    that any other path is confined to a project."""
    if not paths:
        return None
    home = str(Path.home())
    scopes: list[str] = []
    for raw in paths:
        p = raw
        for prefix in ("${HOME}", "$HOME", "~"):
            if p == prefix or p.startswith(prefix + "/"):
                p = home + p[len(prefix) :]
                break
        if "$" in p or not p.startswith("/"):
            return None  # relative or unexpanded: depends on the client's cwd/env
        # normpath keeps a leading "//" (POSIX leaves it implementation-defined);
        # on Linux it is "/" (Codex re-review F10).
        norm = posixpath.normpath(re.sub(r"^/+", "/", p))
        if norm == "/" or (
            any(norm == r or norm.startswith(r + "/") for r in _SYSTEM_ROOTS)
            and not (norm == "/root" or norm.startswith("/root/"))
        ):
            scopes.append("root")  # system state (/etc, /proc, /var, ...) (Antigravity ADV-02)
        elif (
            norm == home
            or home.startswith(norm + "/")  # an ancestor of the home dir
            or re.fullmatch(r"/(home|Users)/[^/]+", norm)
            or norm == "/root" or norm.startswith("/root/")
            or _sensitive_host_path(norm, home)  # ~/.ssh, ~/.aws, ~/.config, ...
        ):
            scopes.append("home")
        else:
            # Not a known sensitive location is not evidence of a project
            # directory: it may be a link to /etc, a macOS /private/etc, a
            # keychain folder, ... The config alone does not establish the
            # boundary, so the scope is unknown (Codex review of ADV-02).
            return None
    for scope in ("root", "home"):
        if scope in scopes:
            return scope
    return None  # pragma: no cover


def _launch_uncertain(command: str, env: dict[str, Any]) -> str | None:
    """Why the configured launcher may not run the package it names, or None.

    A launcher given by path is whatever that file is, and environment
    variables other than credentials (NODE_OPTIONS, npm_config_registry,
    PYTHONPATH, LD_PRELOAD, ...) can change what actually runs, so the
    package is then not identified and no capability is inferred from it
    (Codex capgraph review G01)."""
    if command != PurePosixPath(command).name or "\\" in command:
        return "the launcher is given by path; the package is not identified"
    if any(re.search(_SECRET_NAME, k) is None for k in env):
        return (
            "environment variables other than credentials can change what runs; "
            "the package is not identified"
        )
    return None


def scan_server(label: str, cfg: object, taken: set[str], *, server: str | None = None,
                scope: str = "global", counters: dict[str, int] | None = None) -> ServerScan:
    name = _safe_name(label, taken, counters if counters is not None else {})
    if not isinstance(cfg, dict):
        raise ConfigError(f"server {name!r}: entry must be an object")
    facts: dict[str, Any] = {k: None for k in FACT_KEYS}
    notes: list[str] = []
    package: str | None = None
    identified: str | None = None
    secret_seen = False
    token_seen = False
    url = cfg.get("url")
    kind = str(cfg.get("type", "")).lower()

    if url is not None or kind in ("http", "sse", "streamable-http"):
        if not isinstance(url, str):
            raise ConfigError(f"server {name!r}: 'url' must be a string")
        facts["transport"] = "sse" if kind == "sse" else "http"
        try:
            parts = urlsplit(url)
            host = parts.hostname
            has_userinfo = parts.username is not None or parts.password is not None
            query_keys = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]
        except ValueError:
            # The exception text can quote the URL (and credentials in it).
            raise ConfigError(f"server {name!r}: 'url' is not a valid URL") from None
        reach = _host_scope(host)
        if reach == "loopback":
            notes.append("reached via loopback; the server's own listen address is not visible")
        else:
            facts["bind_scope"] = reach  # reachable at least from there
        if has_userinfo:
            secret_seen = token_seen = True
        if any(re.search(_SECRET_NAME, k) for k in query_keys):
            secret_seen = token_seen = True
        headers = _str_dict(cfg.get("headers"), f"server {name!r}: 'headers'")
        for hname, hval in headers.items():
            if re.search(_SECRET_NAME, hname):
                token_seen = True
                if _is_literal_secret(hname, hval):
                    secret_seen = True
        if token_seen:
            notes.append(
                "the client sends credentials; whether the server REQUIRES them is not visible"
            )
        if url.startswith("http://") and reach not in (None, "loopback"):
            notes.append("remote server over plain http (no TLS)")
    elif isinstance(cfg.get("command"), str):
        facts["transport"] = "stdio"
        args = _str_list(cfg.get("args"), f"server {name!r}: 'args'")
        uncertain = _launch_uncertain(
            cfg["command"], _str_dict(cfg.get("env"), f"server {name!r}: 'env'")
        )
        if uncertain is None:
            ecosystem, spec, rest = _launcher(cfg["command"], args)
        else:
            notes.append(uncertain)
            ecosystem, spec, rest = "", None, args
        if ecosystem == "container":
            facts["sandboxed"], facts["version_pinned"], extra = _container(rest)
            notes += extra
        elif spec is not None:
            package, pinned = _identity(ecosystem, spec)
            if package is not None:
                identified = ecosystem
                facts["version_pinned"] = pinned
                facts["third_party"] = not (
                    (ecosystem == "npm" and package.startswith(_FIRST_PARTY_NPM_SCOPE))
                    or (ecosystem == "pypi" and package in _FIRST_PARTY_PYPI)
                )
                profile = _KNOWN.get((ecosystem, package))
                if profile is not None:
                    for key in ("shell_exec", "can_write", "can_send",
                                "ingests_untrusted_content"):
                        facts[key] = getattr(profile, key)
                    positional = [a for a in rest if not a.startswith("-")]
                    if not profile.touches_fs:
                        facts["fs_scope"] = "none"
                    elif any(a.startswith("-") for a in rest):
                        # an option (e.g. --repository=/) can point the server
                        # elsewhere than the positional paths (Antigravity ADV-02)
                        facts["fs_scope"] = None
                        notes.append("server options present: filesystem scope not analysed")
                    else:
                        facts["fs_scope"] = _fs_scope(positional)
        literal, mentioned = _args_carry_secret(args)
        secret_seen = secret_seen or literal
        token_seen = token_seen or mentioned
    else:
        raise ConfigError(f"server {name!r} has neither 'command' nor 'url'")

    env = _str_dict(cfg.get("env"), f"server {name!r}: 'env'")
    for ename, evalue in env.items():
        if re.search(_SECRET_NAME, ename):
            token_seen = True
            if _is_literal_secret(ename, evalue):
                secret_seen = True
        if isinstance(evalue, str) and _has_url_userinfo(evalue):
            secret_seen = token_seen = True  # e.g. a database URL with user:password
    # Presence can be proven, absence cannot (Codex re-review F19): never
    # claim "no secret" or "no token".
    facts["secrets_in_config"] = True if secret_seen else None
    facts["token_scope"] = None
    if not token_seen:
        notes.append("no credential recognised in the config (this does not prove there is none)")
    return ServerScan(
        name, package, facts, notes, identified, label if server is None else server, scope
    )


def project_id(project: str) -> str:
    """An opaque, stable id for a ``projects.<path>`` entry: outputs must not
    carry the project path (Codex capgraph review G05). Whoever knows the path
    can recompute it."""
    # 128 bits: two project paths must never share an id (Codex capgraph G02)
    return "project-" + hashlib.sha256(project.encode("utf-8")).hexdigest()[:32]


def load_config(path: Path) -> list[tuple[str, str, object]]:
    """``[(scope, server name, server config)]`` from the top-level
    ``mcpServers`` (scope ``global``) and, for ``~/.claude.json``, every
    ``projects.<path>.mcpServers`` (scope ``project-<id>``). Names may repeat
    across scopes; scan_config() gives each a unique file stem, so no server
    is ever dropped."""
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config ({type(exc).__name__})") from None
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError("config file is too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):  # incl. huge ints
        raise ConfigError("config is not valid UTF-8 JSON") from None
    if not isinstance(data, dict):
        raise ConfigError("config must be a JSON object")
    servers: list[tuple[str, str, object]] = []
    top = data.get("mcpServers")
    if isinstance(top, dict):
        servers += [("global", _scalar(str(k), "server name"), v) for k, v in top.items()]
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project, pdata in projects.items():
            inner = pdata.get("mcpServers") if isinstance(pdata, dict) else None
            if isinstance(inner, dict):
                pid = project_id(_scalar(str(project), "project name"))
                servers += [(pid, _scalar(str(k), "server name"), v) for k, v in inner.items()]
    if len(servers) > MAX_SERVERS:
        raise ConfigError(f"too many MCP servers in config (limit {MAX_SERVERS})")
    if not servers:
        raise ConfigError("no MCP servers found (expected 'mcpServers')")
    identities = [(scope, name) for scope, name, _ in servers]
    if len(set(identities)) != len(identities):
        # (scope, name) is how outputs identify a server; never let two share it
        raise ConfigError("two servers share the same scope and name")
    return servers


# File stems the CLI writes next to the per-server inputs.
RESERVED_NAMES = frozenset({"_agent"})


def scan_config(path: Path) -> list[ServerScan]:
    taken: set[str] = set(RESERVED_NAMES)
    counters: dict[str, int] = {}
    return [
        scan_server(
            name if scope == "global" else f"{scope}.{name}", cfg, taken,
            server=name, scope=scope, counters=counters,
        )
        for scope, name, cfg in load_config(path)
    ]


def comment_text(value: object) -> str:
    """Text safe to place on one YAML comment line: line breaks, other control
    characters and Unicode format characters (bidi overrides, zero-width, ...)
    become "?" so attacker-chosen text (a config file name, a server name in a
    note) can never end the comment and add live YAML (Antigravity ADV-01)."""
    import unicodedata

    return "".join(
        "?" if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn") else ch
        for ch in str(value)
    )


def assessment_yaml(scan: ServerScan, source_name: str) -> str:
    import yaml

    body = yaml.safe_dump(
        {"name": f"mcp:{scan.name}", "extensions": {"mcp": scan.facts}},
        sort_keys=False,
        allow_unicode=True,
    )
    header = [
        f"# generated by `skos scan mcp` from {comment_text(source_name)}"
        f" (server: {comment_text(scan.name)})",
        "# null = not visible in the config. Answer what you can, then `skos assess` this file.",
    ]
    header += [f"# note: {comment_text(n)}" for n in scan.notes]
    return "\n".join(header) + "\n" + body
