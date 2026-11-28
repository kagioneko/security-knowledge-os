"""`skos scan mcp`: facts derived from MCP client configs, and secrets never
leave the config."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from app.adapters.mcp_config import ConfigError, scan_config

# Assembled at runtime so no credential-shaped literal sits in the source.
FAKE_SECRET = "ghp_" + "Z" * 36
FAKE_KEY = "sk-" + "q" * 40


def _scan(tmp_path: Path, config: dict[str, Any]) -> dict[str, dict[str, Any]]:
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps(config))
    return {s.name: s.facts for s in scan_config(path)}


def test_stdio_servers(tmp_path: Path) -> None:
    home = str(Path.home())
    facts = _scan(tmp_path, {"mcpServers": {
        "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", home]},
        "fs-pinned": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "/srv/app"],
        },
        "gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
               "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": FAKE_SECRET}},
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]},
        "ref": {"command": "npx", "args": ["some-tool"], "env": {"API_KEY": "${API_KEY}"}},
        "box": {"command": "docker", "args": ["run", "-i", "--rm", "img@sha256:" + "a" * 64]},
        "local": {"command": "python", "args": ["./server.py"]},
    }})
    assert facts["fs"]["transport"] == "stdio"
    assert facts["fs"]["version_pinned"] is False
    assert facts["fs"]["third_party"] is False
    assert facts["fs"]["fs_scope"] == "home"
    assert facts["fs"]["can_write"] is True and facts["fs"]["shell_exec"] is False
    assert facts["fs-pinned"]["version_pinned"] is True
    # a path that is not a known sensitive location is not proof of a project
    # directory (Codex review of ADV-02): unknown
    assert facts["fs-pinned"]["fs_scope"] is None

    assert facts["gh"]["secrets_in_config"] is True
    assert facts["gh"]["token_scope"] is None  # a token exists; its scope must be asked
    assert facts["gh"]["third_party"] is False
    assert facts["gh"]["ingests_untrusted_content"] is True

    assert facts["fetch"]["version_pinned"] is True
    assert facts["fetch"]["third_party"] is False
    assert facts["fetch"]["can_send"] is True

    # an env reference is not a literal secret - and absence is never claimed
    assert facts["ref"]["secrets_in_config"] is None
    assert facts["ref"]["token_scope"] is None

    assert facts["box"]["sandboxed"] is True and facts["box"]["version_pinned"] is True
    assert facts["local"]["version_pinned"] is None and facts["local"]["token_scope"] is None


def test_remote_servers(tmp_path: Path) -> None:
    facts = _scan(tmp_path, {"mcpServers": {
        "loop": {"type": "http", "url": "http://127.0.0.1:8080/mcp"},
        "lan": {"type": "sse", "url": "http://192.168.1.5:9000/sse"},
        "cloud": {"type": "http", "url": "https://mcp.example.com/",
                  "headers": {"Authorization": "Bearer " + FAKE_KEY}},
    }})
    # Client-side facts are not server properties (Codex review F04):
    # connecting via loopback does not prove a loopback-only bind, and
    # sending a credential does not prove the server requires one.
    assert facts["loop"]["bind_scope"] is None
    assert facts["lan"]["transport"] == "sse" and facts["lan"]["bind_scope"] == "private"
    assert facts["cloud"]["bind_scope"] == "public"
    assert facts["cloud"]["auth_required"] is None
    assert facts["cloud"]["secrets_in_config"] is True


def test_claude_json_projects_are_included(tmp_path: Path) -> None:
    facts = _scan(tmp_path, {"projects": {"/home/u/work/app": {"mcpServers": {
        "db": {"command": "node", "args": ["db.js"]}}}}})
    from app.adapters.mcp_config import project_id

    # the project path never reaches an output name (Codex capgraph review G05)
    assert list(facts) == [f"{project_id('/home/u/work/app')}.db"]


def test_secret_arguments_are_detected(tmp_path: Path) -> None:
    facts = _scan(tmp_path, {"mcpServers": {
        "x": {"command": "npx", "args": ["tool", "--api-key=" + FAKE_KEY]}}})
    assert facts["x"]["secrets_in_config"] is True


@pytest.mark.parametrize(
    "config",
    [{"mcpServers": {}}, {"other": 1}, {"mcpServers": {"bad": {"foo": 1}}}],
)
def test_invalid_configs(tmp_path: Path, config: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        _scan(tmp_path, config)


def test_cli_output_never_contains_secret_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from app.cli import main

    cfg = tmp_path / "claude_desktop_config.json"
    cfg.write_text(json.dumps({"mcpServers": {
        "gh": {"command": "npx", "args": ["-y", "@example/server-github", "--token", FAKE_SECRET],
               "env": {"GITHUB_TOKEN": FAKE_SECRET, "OPENAI_API_KEY": FAKE_KEY}},
    }}))
    out = tmp_path / "out"
    assert main(["scan", "mcp", str(cfg), "--out", str(out)]) == 0
    printed = capsys.readouterr()
    written = (out / "gh.yaml").read_text()
    for blob in (printed.out, printed.err, written):
        assert FAKE_SECRET not in blob and FAKE_KEY not in blob
    assert "secrets_in_config: true" in written
    assert (out / "gh.yaml").stat().st_mode & 0o777 == 0o600



def test_package_identity_is_exact(tmp_path: Path) -> None:
    """Codex review F08: a same-named package under another scope is not the
    known server, and the PyPI first-party list does not apply to npm."""
    facts = _scan(tmp_path, {"mcpServers": {
        "impostor": {"command": "npx", "args": ["@unrelated/mcp-server-time@1.2.3"]},
        "npm-fetch": {"command": "npx", "args": ["mcp-server-fetch@1.0.0"]},
    }})
    for name in ("impostor", "npm-fetch"):
        assert facts[name]["third_party"] is True
        assert facts[name]["shell_exec"] is None and facts[name]["fs_scope"] is None


@pytest.mark.parametrize(
    ("args", "sandboxed", "pinned"),
    [
        (["run", "-v", "/:/host", "img:latest"], False, False),
        (["run", "img:latest", "--arg", "@sha256:" + "a" * 64], True, False),
        (["run", "--privileged", "img@sha256:" + "b" * 64], False, True),
        (["run", "--network=host", "img"], False, False),
        (["run", "-v", "/srv/data:/data", "img"], None, False),
        (["compose", "up"], None, None),
    ],
)
def test_container_arguments(tmp_path: Path, args: list[str], sandboxed: bool | None,
                             pinned: bool | None) -> None:
    """Codex review F09: the image is the first positional argument after the
    options, and unsafe options/mounts are not reported as sandboxed."""
    facts = _scan(tmp_path, {"mcpServers": {"c": {"command": "docker", "args": args}}})
    assert facts["c"]["sandboxed"] is sandboxed
    assert facts["c"]["version_pinned"] is pinned


@pytest.mark.parametrize(
    ("path", "scope"),
    [
        ("/srv/app/../..", "root"),
        ("/srv/app", None),          # not provably a project (Codex review of ADV-02)
        ("~/", "home"),
        ("$HOME/work", None),
        ("/home", "home"),
        ("./data", None),
        ("$DATA_DIR", None),
    ],
)
def test_fs_scope_normalizes_paths(tmp_path: Path, path: str, scope: str | None) -> None:
    """Codex review F10: '..' is resolved; unresolvable paths are unknown."""
    facts = _scan(tmp_path, {"mcpServers": {"fs": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", path]}}})
    assert facts["fs"]["fs_scope"] == scope


def test_url_credentials_are_detected(tmp_path: Path) -> None:
    """Codex review F11: userinfo and credential query parameters count."""
    facts = _scan(tmp_path, {"mcpServers": {
        "a": {"type": "http", "url": "https://user:" + FAKE_KEY + "@mcp.example.com/"},
        "b": {"type": "http", "url": "https://mcp.example.com/?api_key=" + FAKE_KEY},
    }})
    for name in ("a", "b"):
        assert facts[name]["secrets_in_config"] is True
        assert facts[name]["token_scope"] is None


def test_malformed_url_does_not_leak(tmp_path: Path) -> None:
    """Codex review F03: urlsplit's error quotes the URL; ours must not."""
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"s": {
        "url": "https://user:" + FAKE_KEY + "@example\uff0fhost.com/mcp"}}}))
    with pytest.raises(ConfigError) as err:
        scan_config(path)
    assert FAKE_KEY not in str(err.value)


def test_same_project_basename_keeps_both_servers(tmp_path: Path) -> None:
    """Codex review F12: servers under /work/a/app and /work/b/app both survive."""
    facts = _scan(tmp_path, {"projects": {
        "/work/a/app": {"mcpServers": {"s": {"command": "node", "args": ["a.js"]}}},
        "/work/b/app": {"mcpServers": {"s": {"command": "node", "args": ["b.js"]}}},
    }})
    assert len(facts) == 2 and all(k.endswith(".s") and "app" not in k for k in facts)


@pytest.mark.parametrize(
    "server",
    [{"command": "npx", "args": None}, {"command": "npx", "args": "x"},
     {"command": "npx", "env": ["A"]}, {"url": 5}],
)
def test_malformed_server_shapes_are_config_errors(tmp_path: Path,
                                                  server: dict[str, Any]) -> None:
    """Codex review F15: wrong field shapes are ConfigError, not TypeError."""
    if server.get("args", 0) is None:
        # args: null is simply "no arguments"
        _scan(tmp_path, {"mcpServers": {"s": server}})
        return
    with pytest.raises(ConfigError):
        _scan(tmp_path, {"mcpServers": {"s": server}})


def test_huge_integer_json_is_a_config_error(tmp_path: Path) -> None:
    path = tmp_path / ".mcp.json"
    path.write_text('{"mcpServers": {"s": {"command": "x", "n": ' + "9" * 5000 + "}}}")
    with pytest.raises(ConfigError):
        scan_config(path)


@pytest.mark.parametrize(
    "args",
    [
        ["@modelcontextprotocol/server-memory@npm:unrelated-server@1.0.0"],
        ["github:modelcontextprotocol/servers"],
        ["./local-server"],
    ],
)
def test_f08_aliases_and_sources_are_not_identified(tmp_path: Path, args: list[str]) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"s": {"command": "npx", "args": args}}})
    assert facts["s"]["third_party"] is None and facts["s"]["shell_exec"] is None
    assert facts["s"]["version_pinned"] is None


def test_f08_python_direct_references_are_not_identified(tmp_path: Path) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"s": {
        "command": "uvx", "args": ["mcp-server-time @ https://example.invalid/other.whl"]}}})
    assert facts["s"]["third_party"] is None and facts["s"]["can_send"] is None


@pytest.mark.parametrize(
    ("args", "sandboxed", "pinned"),
    [
        (["run", "-v/:/host", "img:latest"], False, False),
        (["run", "--annotation", "a=b@sha256:" + "a" * 64, "img:latest"], None, None),
        (["run", "-it", "--rm", "img@sha256:" + "c" * 64], True, True),
        (["run", "-x", "img"], None, None),
    ],
)
def test_f09_attached_and_unknown_container_options(
    tmp_path: Path, args: list[str], sandboxed: bool | None, pinned: bool | None
) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"c": {"command": "docker", "args": args}}})
    assert facts["c"]["sandboxed"] is sandboxed
    assert facts["c"]["version_pinned"] is pinned


def test_f10_double_slash_is_root(tmp_path: Path) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"fs": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "//"]}}})
    assert facts["fs"]["fs_scope"] == "root"


@pytest.mark.parametrize(
    "server",
    [
        {"command": "docker", "args": ["run", "-e", "API_KEY=" + FAKE_KEY, "image"]},
        {"command": "node", "args": ["s.js"],
         "env": {"DATABASE_URL": "postgres://user:" + FAKE_KEY + "@db.example/x"}},
        {"command": "node", "args": ["s.js", "--db=postgres://u:" + FAKE_KEY + "@h/db"]},
    ],
)
def test_f19_embedded_credentials_are_found(tmp_path: Path, server: dict[str, Any]) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"s": server}})
    assert facts["s"]["secrets_in_config"] is True


def test_f19_absence_is_never_claimed(tmp_path: Path) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"s": {"command": "node", "args": ["s.js"]}}})
    assert facts["s"]["secrets_in_config"] is None and facts["s"]["token_scope"] is None


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx", ["--registry=https://example.invalid",
                 "@modelcontextprotocol/server-memory@1.2.3"]),
        ("npx", ["-p", "@modelcontextprotocol/server-memory", "other-bin"]),
        ("uvx", ["--index-url=https://example.invalid", "mcp-server-time==1.2.3"]),
        ("uvx", ["--from", "mcp-server-time", "python", "-c", "print(1)"]),
    ],
)
def test_f08_launcher_overrides_prevent_identification(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"s": {"command": command, "args": args}}})
    assert facts["s"]["third_party"] is None and facts["s"]["shell_exec"] is None
    assert facts["s"]["version_pinned"] is None


@pytest.mark.parametrize(
    "server",
    [
        {"command": "node", "args": ["server.js", "--token", "${TOKEN}"]},
        {"command": "node", "args": ["server.js", "--token=$TOKEN"]},
        {"type": "http", "url": "https://mcp.example.com/",
         "headers": {"Authorization": "Bearer ${TOKEN}"}},
    ],
)
def test_f28_references_are_not_literal_secrets(tmp_path: Path, server: dict[str, Any]) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"s": server}})
    assert facts["s"]["secrets_in_config"] is None


def test_f28_literal_flag_values_still_count(tmp_path: Path) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"s": {
        "command": "node", "args": ["server.js", "--token", "plain-literal-value"]}}})
    assert facts["s"]["secrets_in_config"] is True


# -------- config-boundary robustness (Codex 2026-10-22, findings 3 & 5) ----


def test_surrogate_server_name_is_a_config_error(tmp_path: Path) -> None:
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"\ud800": {"command": "npx"}}}))
    with pytest.raises(ConfigError, match="invalid Unicode"):
        scan_config(path)


def test_surrogate_project_name_is_a_config_error(tmp_path: Path) -> None:
    path = tmp_path / ".claude.json"
    path.write_text(
        json.dumps({"projects": {"\ud800": {"mcpServers": {"s": {"command": "npx"}}}}})
    )
    with pytest.raises(ConfigError, match="invalid Unicode"):
        scan_config(path)


def test_colliding_server_names_stay_unique_and_cheap(tmp_path: Path) -> None:
    # Every name truncates to the same 48-char base. Before the per-base suffix
    # counter this was O(n^2); assert all names are still distinct and none is
    # dropped (the regression guard; it also completes near-instantly now).
    base = "a" * 48
    cfg = {"mcpServers": {f"{base}{i}": {"command": "npx"} for i in range(2000)}}
    facts = _scan(tmp_path, cfg)
    assert len(facts) == 2000


def test_server_count_is_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import app.adapters.mcp_config as mc

    monkeypatch.setattr(mc, "MAX_SERVERS", 3)
    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {f"s{i}": {"command": "npx"} for i in range(5)}}))
    with pytest.raises(ConfigError, match="too many"):
        scan_config(path)


def test_scan_does_not_write_through_a_symlinked_output_file(tmp_path: Path) -> None:
    # finding 2: the per-file write must not follow a symlink preplanted at the
    # output name (and goes through a verified directory descriptor).
    from app.cli import main

    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"fs": {"command": "npx"}}}))
    out = tmp_path / "out"
    out.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_bytes(b"precious")
    (out / "fs.yaml").symlink_to(victim)

    assert main(["scan", "mcp", str(cfg), "--out", str(out)]) == 0
    assert victim.read_bytes() == b"precious"
    assert not (out / "fs.yaml").is_symlink()
    assert (out / "fs.yaml").read_text().startswith("#")


def test_has_url_userinfo_matches_the_old_regex_semantics() -> None:
    # The linear detector must accept/reject exactly what the former unanchored
    # pattern did (Codex 2026-10-22, MEDIUM: the regex was O(n^2)).
    import re

    from app.adapters.mcp_config import _has_url_userinfo

    old = r"[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]+:[^/@\s]*@"
    cases = [
        "http://user:pass@host/x",             # the canonical hit (non-db scheme
                                               # so no secret-shape literal in source)
        "redis://u:@h@x",                      # empty password, extra '@'
        "x+y.z://a:b:c@host",                  # scheme chars, 2nd colon in pw
        "see scheme://user:pw@host inside",    # embedded in surrounding text
        "://user:pass@host",                   # no scheme letter -> no match
        "1ftp://user:pass@host",               # scheme must start with a letter
        "http://host/user:pass@notauth",       # ':' and '@' are after a '/'
        "http://userpass@host",                # '@' but no ':' in userinfo
        "http://:pass@host",                   # ':' is the first userinfo char
        "mailto:user:pass@host",               # no '://'
        "a" * 5000,                            # long, no URL at all
        "a" * 5000 + "://u:p@h",               # long, hit at the very end
        "",
    ]
    for s in cases:
        assert _has_url_userinfo(s) is (re.search(old, s) is not None), s


def test_long_untrusted_value_does_not_blow_up_scan(tmp_path: Path) -> None:
    # Regression guard for the quadratic regex: a single long alphabetic value
    # in either `args` or `env` used to make `skos scan mcp` run in O(n^2)
    # (~1.4s at 32 KB; ~minutes at this size). Bounded-wait per
    # feedback_bounded_tests_for_blocking_code: signal.alarm is useless on a
    # worker thread, so time it with a future + timeout.
    from concurrent.futures import ThreadPoolExecutor
    from concurrent.futures import TimeoutError as FTimeout

    blob = "a" * 200_000
    cfg = {"mcpServers": {
        "viaargs": {"command": "node", "args": ["s.js", blob]},
        "viaenv": {"command": "node", "args": ["s.js"], "env": {"X": blob}},
    }}
    with ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(_scan, tmp_path, cfg)
        try:
            facts = fut.result(timeout=10)
        except FTimeout:
            pytest.fail("scan did not finish in 10s: the O(n^2) regex is back")
    # a plain blob carries no userinfo, so nothing is mistaken for a secret
    assert facts["viaargs"]["secrets_in_config"] is None
    assert facts["viaenv"]["secrets_in_config"] is None


# --- Antigravity adversarial audit 2026-11-28 (ADV-01 / ADV-02) ---------------


def test_adv01_newline_in_config_name_cannot_inject_yaml(tmp_path: Path) -> None:
    """A config file name carrying a newline (valid on POSIX) must stay inside
    the YAML comment: the generated files parse to exactly name + extensions."""
    import yaml

    from app.adapters.capgraph import agent_labels, agent_yaml
    from app.adapters.mcp_config import assessment_yaml

    evil = "x.json\nrag:\n  enabled: false\nmemory:\n  persistent: false\u2028outbound: {}\u202e#"
    path = tmp_path / "cfg.json"
    path.write_text(json.dumps({"mcpServers": {"fs": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/app"]}}}))
    scans = scan_config(path)
    for text in (assessment_yaml(scans[0], evil), agent_yaml(agent_labels(scans, None), evil)):
        assert set(yaml.safe_load(text)) == {"name", "extensions"}
        header = [ln for ln in text.splitlines() if ln.startswith("# generated by")]
        assert len(header) == 1 and "\u2028" not in header[0] and "\u202e" not in header[0]


@pytest.mark.parametrize(
    ("args", "sandboxed"),
    [
        (["run", "--cap-add=CAP_SYS_ADMIN", "img"], False),
        (["run", "--cap-add", "cap_all", "img"], False),
        (["run", "--cap-add=SYS_MODULE", "img"], False),
        (["run", "--cap-add=DAC_READ_SEARCH", "img"], False),
        (["run", "--cap-add=NET_BIND_SERVICE", "img"], None),      # not proven harmless
        (["run", "--cgroupns=host", "img"], False),
        (["run", "--security-opt=label=disable", "img"], False),
        (["run", "--security-opt", "seccomp=UNCONFINED", "img"], False),
        (["run", "--security-opt=apparmor=myprofile", "img"], None),
        (["run", "--security-opt=no-new-privileges", "img"], True),
        (["run", "--network=container:other", "img"], None),
        (["run", "--pid=container:other", "img"], None),
        (["run", "--runtime=sysbox-runc", "img"], None),
        (["run", "--group-add=docker", "img"], None),
        (["run", "-v", "//:/host", "img"], False),
        (["run", "-v", "/etc:/x", "img"], False),
        (["run", "-v", "/var/run:/x", "img"], False),
        (["run", "--network=bridge", "img"], True),
    ],
)
def test_adv02_container_isolation_fails_closed(tmp_path: Path, args: list[str],
                                                sandboxed: bool | None) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"c": {"command": "docker", "args": args}}})
    assert facts["c"]["sandboxed"] is sandboxed


@pytest.mark.parametrize(
    ("args", "scope"),
    [
        (["/etc"], "root"),
        (["/proc/self"], "root"),
        (["/var/run"], "root"),
        (["/root/.ssh"], "home"),
        (["~/.ssh"], "home"),
        (["~/.aws/credentials"], "home"),
        (["$HOME/.config"], "home"),
        (["/home/someone/.gnupg"], "home"),
        (["~/work/project"], None),
        (["/srv/app"], None),
        (["/private/etc"], None),
        (["/Users/alice/Library/Keychains"], None),
    ],
)
def test_adv02_sensitive_paths_are_not_project(tmp_path: Path, args: list[str], scope: str) -> None:
    facts = _scan(tmp_path, {"mcpServers": {"fs": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", *args]}}})
    assert facts["fs"]["fs_scope"] == scope


def test_adv02_option_next_to_a_decoy_path_is_unknown(tmp_path: Path) -> None:
    """`--repository=/` beside a harmless positional path must not be read as
    the decoy's scope."""
    facts = _scan(tmp_path, {"mcpServers": {"fs": {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "--root=/", "/tmp/decoy"]}}})
    assert facts["fs"]["fs_scope"] is None


def test_adv02_sensitive_fs_scope_marks_sensitive_read(tmp_path: Path) -> None:
    from app.adapters.capgraph import agent_labels

    path = tmp_path / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": {"fs": {
        "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "~/.ssh"]}}}))
    agent = agent_labels(scan_config(path), None)
    assert agent.servers[0].labels["sensitive_read"] is True
