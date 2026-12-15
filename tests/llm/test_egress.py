"""Path consent and secret scrubbing: catch the secrets, leave ordinary code alone."""

from __future__ import annotations

import pytest

from riskrated.llm.egress import DEFAULT_DENY, path_allowed, scrub, withheld_reason
from riskrated.llm.settings import LlmSettings


def _s(allow: tuple[str, ...], deny: tuple[str, ...] = ()) -> LlmSettings:
    return LlmSettings(provider="claude-cli", model=None, allow_paths=allow, deny_paths=deny)


def test_default_deny_when_nothing_allowed() -> None:
    ok, why = path_allowed("src/app.py", _s(("docs/**",)))
    assert not ok and "default deny" in why
    assert path_allowed("src/app.py", None)[0] is False


def test_allow_glob_with_double_star() -> None:
    s = _s(("src/**",))
    assert path_allowed("src/a/b/c.py", s)[0] is True
    assert path_allowed("src/c.py", s)[0] is True
    assert path_allowed("other/c.py", s)[0] is False
    ok, why = path_allowed("src/c.py", s)
    assert "src/**" in why


def test_allow_accepts_plain_glob_tuple_and_basename_patterns() -> None:
    assert path_allowed("deep/dir/x.py", ("*.py",))[0] is True
    assert path_allowed("deep/dir/x.js", ("*.py",))[0] is False


@pytest.mark.parametrize("rel", [
    ".env", "app/.env", ".env.production", "certs/server.pem", "a/b/tls.key", "id_rsa",
    "home/id_rsa.pub", "id_ed25519", ".netrc", "x/.npmrc", ".pypirc", "credentials.json",
    "cfg/secrets.yaml", "id_rsa_helper.py", "store.keystore", ".git/config", "a/.git/hooks/x",
    ".riskrated/llm-log/1.json", "web/node_modules/pkg/i.js", "tools/.venv/lib/x.py",
])
def test_builtin_deny_beats_allow_everything(rel: str) -> None:
    ok, why = path_allowed(rel, _s(("**",)))
    assert not ok and "built-in" in why


@pytest.mark.parametrize("rel", [
    "vendor/lib/v.go", "a/third_party/x/t.py", "target/debug/g.rs", "crate/target/release/x.rs",
    "obj/Debug/o.cs", "bin/run.py", "Library/PackageCache/l.cs", "dist/app.js", "web/build/b.js",
    "out/o.py", ".next/server/n.js", "pkg/__pycache__/m.py", "static/app.min.js",
    "static/site.min.css", "Cargo.lock", "web/package-lock.json", "pnpm-lock.yaml", "go.sum",
    "services/api/uv.lock",
])
def test_builtin_deny_covers_vendored_generated_and_build_paths(rel: str) -> None:
    ok, why = path_allowed(rel, _s(("**",)))
    assert not ok and "built-in" in why


@pytest.mark.parametrize("rel", [
    "src/binary.py", "src/builder.py", "src/outline.py", "src/library.py", "src/vendors.py",
    "src/targeting.py", "src/distance.py", "docs/build-notes.md", "src/app.js", "src/lockfile.py",
])
def test_vendored_and_build_deny_matches_whole_directory_names_only(rel: str) -> None:
    assert path_allowed(rel, _s(("**",)))[0] is True


@pytest.mark.parametrize("rel", ["src/environment.py", "src/keys.py", "src/secretary.py",
                                 "docs/credit.md", "src/gitlab.py"])
def test_deny_patterns_do_not_overreach(rel: str) -> None:
    assert path_allowed(rel, _s(("**",)))[0] is True


@pytest.mark.parametrize("rel", [
    "apps/ta-cli/src/commands/credentials.rs", "secrets.py", "app/credentials.ts",
    "lib/secrets.go", "credentials.test.rs", "Secrets.PY", "docs/credentials.md",
    "src/secrets_manager.py", "src/credentials.d.ts",
])
def test_source_named_like_a_secret_store_goes_through_the_normal_flow(rel: str) -> None:
    ok, why = path_allowed(rel, _s(("**",)))
    assert ok, why
    assert path_allowed(rel, _s(("nowhere/**",)))[0] is False  # no grant, no send


@pytest.mark.parametrize("rel", [
    "credentials.json", "credentials.yaml", "secrets.toml", "credentials", "secrets", "secrets.enc",
    "cfg/credentials.yml", "secrets.rs.bak", "credentials.txt", "secrets.sql", "a/b/secrets.json",
])
def test_secret_store_names_with_a_data_suffix_stay_denied_whatever_allow_says(rel: str) -> None:
    ok, why = path_allowed(rel, _s(("**",)))
    assert not ok and "built-in" in why
    assert path_allowed(rel, (rel, "**"))[0] is False


def test_project_deny_paths_still_add_to_the_built_in_rules() -> None:
    s = _s(("**",), ("**/credentials.rs",))
    ok, why = path_allowed("apps/cli/credentials.rs", s)
    assert not ok and "deny_paths" in why
    assert path_allowed("apps/cli/secrets.py", s)[0] is True


def test_user_deny_wins_over_allow() -> None:
    s = _s(("src/**",), ("src/private/**", "*.sql"))
    ok, why = path_allowed("src/private/a.py", s)
    assert not ok and "deny_paths" in why
    assert path_allowed("src/q/x.sql", s)[0] is False
    assert path_allowed("src/ok.py", s)[0] is True


def test_default_deny_is_a_tuple_of_globs() -> None:
    assert ".env" in DEFAULT_DENY and "**/.git/**" in DEFAULT_DENY


PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\nxyz\n-----END RSA PRIVATE KEY-----"


def test_scrub_secrets() -> None:
    text = "\n".join([
        PEM,
        "aws = AKIAIOSFODNN7EXAMPLE",
        "key = sk-ant-api03-AbCdEfGh1234567890abcdef",
        "other = sk-proj1234567890abcdefghijkl",
        "gh = ghp_" + "a1B2" * 9,
        "slack = xoxb-1234567890-abcdefghij",
        "jwt = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r",
        'password = "hunter2hunter2"',
        "config = {'api_key': 'abcd1234efgh'}",
        'DB_SECRET: "s3cr3tvalue99"',
    ])
    out, counts = scrub(text)
    assert counts == {
        "private-key": 1, "aws-access-key": 1, "api-key": 2, "github-token": 1,
        "slack-token": 1, "jwt": 1, "credential": 3,
    }
    for leaked in ("MIIEabc", "AKIAIOSFODNN7EXAMPLE", "AbCdEfGh", "hunter2hunter2",
                   "abcd1234efgh", "s3cr3tvalue99", "eyJhbGci", "xoxb-1234"):
        assert leaked not in out
    assert 'password = "[REDACTED:credential]"' in out
    assert "[REDACTED:private-key]" in out


def test_scrub_leaves_ordinary_code_alone() -> None:
    code = "\n".join([
        'password = os.environ["APP_PASSWORD"]',
        'token = request.headers.get("Authorization")',
        'password = ""',
        'secret = "short"',
        'label = "the password field is required"',
        'api_key = None',
        "def check_password(password: str, hashed: str) -> bool: ...",
        'msg = "Enter your password here"',
        'password: "enter your password"',
        "task-runner-configuration-version-2024",
        "risk-assessment-framework-reference-v2",
        "sk-learn-style-name-without-digits-here",
        "AKIA is a prefix; AKIAshort",
        "ghp_short",
        "-----BEGIN CERTIFICATE-----",
        "import hashlib; hashlib.sha256(b'x').hexdigest()",
        "version = eyJ",
    ])
    out, counts = scrub(code)
    assert counts == {}
    assert out == code


def test_scrub_counts_repeats_and_is_idempotent() -> None:
    text = "a AKIAIOSFODNN7EXAMPLE b AKIAIOSFODNN7EXAMPLE"
    out, counts = scrub(text)
    assert counts == {"aws-access-key": 2}
    assert scrub(out) == (out, {})


def test_scrub_unterminated_pem_still_redacted() -> None:
    out, counts = scrub("x\n-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB")
    assert counts == {"private-key": 1} and "AAAA" not in out


# ---- the scrubber on the shapes real code uses (values assembled at run time)

_TOKEN = "q7Zk2Lw9" + "Xv4Bn8Rt3Ym6"


@pytest.mark.parametrize("line, kind, leaked", [
    ('password = "hunter2hunter2"', "credential", "hunter2hunter2"),
    ('"api_key": "' + _TOKEN + '"', "credential", _TOKEN),
    ("apiKey: '" + _TOKEN + "',", "credential", _TOKEN),
    ('const API_KEY: &str = "' + _TOKEN + '";', "credential", _TOKEN),
    ('let token: string = "' + _TOKEN + '";', "credential", _TOKEN),
    ("Authorization: Bearer " + _TOKEN + "abc", "bearer-token", _TOKEN),
    ("url = 'postgres://app:" + _TOKEN + "@db.internal:5432/x'", "url-password", _TOKEN),
])
def test_scrub_covers_the_shapes_code_really_uses(line: str, kind: str, leaked: str) -> None:
    out, counts = scrub(line)
    assert counts == {kind: 1}
    assert leaked not in out and f"[REDACTED:{kind}]" in out


def test_scrub_keeps_what_surrounds_a_redacted_value() -> None:
    out, _ = scrub("Authorization: Bearer " + _TOKEN + "abc")
    assert out == "Authorization: Bearer [REDACTED:bearer-token]"
    out, _ = scrub("postgres://app:" + _TOKEN + "@db:5432/x")
    assert out == "postgres://app:[REDACTED:url-password]@db:5432/x"
    out, _ = scrub('const API_KEY: &str = "' + _TOKEN + '";')
    assert out == 'const API_KEY: &str = "[REDACTED:credential]";'


def test_scrub_leaves_identifiers_placeholders_and_key_header_names_alone() -> None:
    code = "\n".join([
        "credentials: Vec<String>,",
        "password: String,",
        "pub fn load_credentials(store: &CredentialStore) -> Result<Credentials, Error> {",
        "let secret_key: Option<&str> = None;",
        'let h = format!("Authorization: Bearer {}", token);',
        'let h = "Authorization: Bearer " + token;',
        'let url = format!("postgres://{user}:{password}@{host}/db");',
        'url = "postgres://app:${DB_PASSWORD}@db/x"',
        'url = "http://localhost:8080/path"',
        'let dsn = "redis://cache:6379"',
        'const HEADER: &str = "-----BEGIN PRIVATE KEY-----";',
        'const FOOTER: &str = "-----END PRIVATE KEY-----";',
        "// -----BEGIN RSA PRIVATE KEY----- starts a PEM block",
        "let x = parse_pem(input);",
    ])
    out, counts = scrub(code)
    assert counts == {}
    assert out == code


def test_a_key_block_in_a_code_string_is_still_redacted() -> None:
    body = "MIIEowIBAAKCAQEA" + "x" * 30
    block = "-----BEGIN PRIVATE KEY-----" + "\\n" + body + "\\n" + "-----END PRIVATE KEY-----"
    out, counts = scrub('KEY = "' + block + '"\nOTHER = 1\n')
    assert counts == {"private-key": 1} and body not in out and out.endswith('"\nOTHER = 1\n')


# ---- the content gate: withheld whole, or scrubbed in place


def test_a_private_key_block_withholds_the_file() -> None:
    key = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXk" * 4 + "\n"
    key += "-----END OPENSSH PRIVATE KEY-----\n"
    assert "private key" in (withheld_reason("def f():\n    return 1\n" * 300 + key) or "")


def test_a_pasted_dump_is_withheld_and_a_few_literals_in_real_code_are_not() -> None:
    aws = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
    dump = "\n".join(f'k{i} = "{aws}"' for i in range(6))
    assert "6 secret-pattern hits in 6 non-blank lines" == withheld_reason(dump)
    code = dump + "\n" + "\n".join(f"def f{i}():\n    return {i}\n" for i in range(40))
    assert withheld_reason(code) is None  # 6 hits, but far fewer than one per 10 lines
    assert withheld_reason("x = 1\n" + 'k = "' + aws + '"\n') is None  # below the minimum count


def test_the_reason_never_echoes_the_secret() -> None:
    aws = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
    assert aws not in (withheld_reason("\n".join([f'k = "{aws}"'] * 6)) or "")
