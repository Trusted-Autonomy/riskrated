"""Source named like a secret store is read and scrubbed; a file that holds secrets is withheld.

Secret values are assembled at run time so this repository holds no real-looking secret.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from riskrated.draft.cli import main as draft_main
from riskrated.draft.facts import build_facts
from riskrated.draft.ledger import build_coverage, render_coverage
from riskrated.draft.model import (
    CodeRef,
    DraftBatch,
    RiskDraft,
    SourceQuote,
    SuggestedRating,
)
from riskrated.draft.prompts import build_identify
from riskrated.draft.runplan import identify_requests, plan_run, resolve_limits
from riskrated.draft.segments import render_slice
from riskrated.draft.validate import validate_batch
from riskrated.draft_limits import DraftLimits
from riskrated.llm.egress import path_allowed

AWS = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
BEGIN = "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
END = "-----" + "END RSA PRIVATE KEY" + "-----"
PEM = BEGIN + "\nMIIEowIBAAKCAQEA" + "x" * 40 + "\n" + "y" * 64 + "\n" + END + "\n"

CREDENTIALS_RS = f'''\
use std::collections::HashMap;

const API_KEY: &str = "{AWS}";

pub struct CredentialStore {{
    credentials: Vec<String>,
    password: String,
}}

pub fn load_credentials(store: &CredentialStore) -> usize {{
    if store.credentials.is_empty() {{
        return 0;
    }}
    store.credentials.len()
}}
'''
SECRETS_PY = '''\
def secrets_for(user, vault):
    if user is None:
        raise PermissionError("no user")
    return vault.get(user)
'''


def _tree(tmp_path: Path) -> Path:
    for rel, text in {
        "app/credentials.rs": CREDENTIALS_RS,
        "app/secrets.py": SECRETS_PY,
        "app/key_holder.py": "KEY = '''" + PEM + "'''\n",
        "app/plain.py": "def plain():\n    return 1\n",
    }.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def _plan(root: Path, allow: tuple[str, ...] = ("app/**",)):  # type: ignore[no-untyped-def]
    facts = build_facts(root)
    limits = resolve_limits(DraftLimits(), max_input_chars=60000, take_all=True)
    plan = plan_run(
        facts, root, components=["app"], clause_keys=(),
        allowed=lambda rel: path_allowed(rel, allow), limits=limits,
    )
    return facts, plan


def test_source_files_named_credentials_and_secrets_are_read_and_sliced(tmp_path: Path) -> None:
    _, plan = _plan(_tree(tmp_path))
    assert {"app/credentials.rs", "app/secrets.py", "app/plain.py"} <= set(plan.segmented)
    assert all(plan.segmented[p].slices for p in ("app/credentials.rs", "app/secrets.py"))
    assert "app/credentials.rs" not in plan.unread_files


def test_a_literal_is_redacted_and_ordinary_identifiers_stay_readable(tmp_path: Path) -> None:
    facts, plan = _plan(_tree(tmp_path))
    sf = plan.segmented["app/credentials.rs"]
    shown = "\n".join(render_slice(sf, s) for s in sf.slices)
    assert AWS not in shown
    assert "[REDACTED:aws-access-key]" in shown
    for kept in ("credentials: Vec<String>", "password: String", "fn load_credentials(",
                 "pub struct CredentialStore", "store.credentials.is_empty()"):
        assert kept in shown
    assert sf.lines_total == len(CREDENTIALS_RS.splitlines())


def test_the_redaction_count_per_file_reaches_the_request(tmp_path: Path) -> None:
    facts, plan = _plan(_tree(tmp_path))
    [request] = identify_requests(plan, "app", ())
    built = build_identify(facts, request, plan.segmented)
    sent = {f.path: f for f in built.files}
    assert sent["app/credentials.rs"].redactions == {"aws-access-key": 1}
    assert sent["app/secrets.py"].redactions == {}
    assert AWS not in json.dumps([m.content for m in built.messages])


def test_a_file_with_a_private_key_block_is_withheld_whole(tmp_path: Path) -> None:
    _, plan = _plan(_tree(tmp_path))
    assert "app/key_holder.py" not in plan.segmented
    reason, why = plan.unread_files["app/key_holder.py"]
    assert reason == "secret-content" and "private key" in why
    assert "MIIEowIBAAKCAQEA" not in why


def test_a_pasted_dump_of_many_secrets_is_withheld_but_a_few_in_a_big_file_are_scrubbed(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    dump = "\n".join(f'TOKEN_{i} = "ghp_' + "a1B2c3D4" * 5 + '"' for i in range(8))
    (root / "app/dump.py").write_text(dump + "\n", encoding="utf-8")
    filler = "\n".join(f"def f{i}():\n    return {i}\n" for i in range(40))
    (root / "app/fixtures.py").write_text(
        f"A = \"{AWS}\"\nB = \"{AWS}\"\n{filler}", encoding="utf-8"
    )
    _, plan = _plan(root)
    assert plan.unread_files["app/dump.py"][0] == "secret-content"
    assert "8 secret-pattern hits" in plan.unread_files["app/dump.py"][1]
    assert "app/fixtures.py" in plan.segmented  # 2 hits in a long file: scrubbed in place


def test_secret_content_is_reported_apart_from_not_allowed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _tree(tmp_path)
    (root / "app/id_rsa_helper.py").write_text("x = 1\n", encoding="utf-8")
    assert draft_main(["plan", str(root), "--provider", "file", "--responses", str(root),
                       "--allow", "app/**", "--component", "app", "--all", "--json", "-"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert list(plan["not_allowed"]) == ["app/id_rsa_helper.py"]
    assert list(plan["secret_content"]) == ["app/key_holder.py"]
    facts, built_plan = _plan(root)
    reasons = {f["path"]: f.get("reason") for f in build_coverage(facts, built_plan)["files"]}
    assert reasons["app/key_holder.py"] == "secret-content"
    assert reasons["app/id_rsa_helper.py"] == "not-allowed"


def test_show_lists_secret_content_files_apart_from_not_allowed(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "app/id_rsa_helper.py").write_text("x = 1\n", encoding="utf-8")
    facts, plan = _plan(root)
    text = "\n".join(render_coverage(build_coverage(facts, plan)))
    assert "1 file(s) not allowed by the path rules (not-allowed)" in text
    assert "1 file(s) withheld for secret content (secret-content)" in text
    assert "not sent: app/key_holder.py" in text


# ---- the quote check sees what the model saw


def _validate(root: Path, quote: str, path: str = "app/credentials.rs"):  # type: ignore[no-untyped-def]
    facts = build_facts(root)
    draft = RiskDraft(
        title="Credential store is read without a check",
        outcome=facts.outcomes[0].id,
        domain="SEC",
        domain_reason="Credentials are secrets.",
        mechanism="The store is read directly.",
        damage="A credential is exposed.",
        implementation=(CodeRef(path, "load_credentials"),),
        quotes=(SourceQuote(path, quote),),
        suggested=SuggestedRating("I3", 2, "Needs access first."),
        clause_keys=(),
        covering_tests=(),
        confidence="medium",
    )
    return validate_batch(DraftBatch(drafts=(replace(draft),)), facts, root)


def test_a_quote_of_a_redacted_line_resolves_and_a_quote_of_the_secret_does_not(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    ok = _validate(root, 'const API_KEY: &str = "[REDACTED:aws-access-key]";')
    assert [q.line for q in ok.accepted[0].quotes] == [3]
    bad = _validate(root, f'const API_KEY: &str = "{AWS}";')
    assert not bad.accepted and "not found in app/credentials.rs" in bad.rejected[0].reasons[0]


def test_a_quote_from_a_withheld_file_is_rejected(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    result = _validate(root, "KEY = '''" + BEGIN, path="app/key_holder.py")
    assert not result.accepted
    assert any("secret-content" in r for r in result.rejected[0].reasons)


def test_dry_run_shows_the_redaction_count_and_never_the_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _tree(tmp_path)
    assert draft_main(["run", str(root), "--provider", "file", "--responses", str(root),
                       "--allow", "app/**", "--component", "app", "--all", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "send app/credentials.rs lines 1-15  (redacted: aws-access-key 1)" in out
    assert "send app/secrets.py lines 1-4\n" in out
    assert "send app/key_holder.py" not in out and AWS not in out
    assert "withheld, secret content: app/key_holder.py" in out
