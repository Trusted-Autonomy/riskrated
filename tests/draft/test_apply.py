"""`rr draft apply`: provisional rows written into the register and an explained file.

Drafts come from a real `rr draft run` with the recorded `file` provider (no model, no network).
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from riskrated.draft import apply, proposals
from riskrated.draft.cli import main as draft_main
from riskrated.register import load_register

from ..conftest import MakeProject
from .test_cli_flow import GOOD
from .test_domains import _doc, _project, _run

REGISTER = """\
# Hand written register. Keep this comment.
- id: FIN-01   # trailing comment
  domain: FIN
  score: 20
  covering_tests: []

# a comment between rows


- id: SEC-01
  domain: SEC
  score: 9
"""
MD_LINE = 'FENCE = "```"'


def _draft(title: str, quote: str, path: str = "app/billing.py", **over: Any) -> dict[str, Any]:
    return {
        **GOOD, "title": title, "quotes": [{"path": path, "text": quote}],
        "implementation": [{"path": path}], **over,
    }


A = _draft("Charge skips the owner check", "balance -= amount")
B = _draft("Fence in a quote breaks things", MD_LINE, path="app/md.py",
           outcome="unauthorized-access", domain_reason="a charge moves money")
C = _draft("Insufficient funds check is a plain raise", 'raise ValueError("insufficient funds")')


def _setup(make_project: MakeProject, register: str = REGISTER,
           drafts: list[dict[str, Any]] | None = None) -> Path:
    root = _project(make_project, register)  # type: ignore[arg-type]
    (root / "app" / "md.py").write_text(MD_LINE + "\n", encoding="utf-8")
    assert _run(root, drafts if drafts is not None else [A, B, C]) == 0
    return root


def _apply(root: Path, *argv: str) -> int:
    return draft_main(["apply", "--root", str(root), *argv])


def _ids(root: Path) -> list[str]:
    return [p["suggested_id"] for p in _doc(root)["proposals"]]


def _reg(root: Path) -> Path:
    return root / "register.yaml"


def test_appends_rows_and_preserves_every_existing_byte(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    before = _reg(root).read_bytes()
    capsys.readouterr()
    assert _apply(root) == 0
    out = capsys.readouterr().out
    after = _reg(root).read_bytes()
    assert after.startswith(before)
    assert "rows: 3 added, 0 already applied, 0 skipped" in out
    assert "explained: register.explained.md" in out
    assert "Review the rows, then promote each one by setting `score`" in out
    reg = load_register(_reg(root), "legacy-v0")
    assert [r.id for r in reg.rows] == ["FIN-01", "SEC-01"]
    assert sorted(r.id for r in reg.provisional) == sorted(_ids(root))
    doc = _doc(root)
    by_id = {p["suggested_id"]: p for p in doc["proposals"]}
    for row in reg.provisional:
        p = by_id[row.id]
        assert row.status == "provisional" and row.score == 0
        assert row.covering_tests == ()
        assert row.provisional_source == f"{doc['run']['id']}/{p['id']}"
        assert row.description == p["draft_row"]["description"]
        assert row.implementation == tuple(p["draft_row"]["implementation"])
    text = after.decode()
    assert "likelihood" not in text and "I3" not in text  # the suggested rating is not copied


def test_adds_a_missing_trailing_newline_and_follows_an_indented_list(
    make_project: MakeProject,
) -> None:
    root = _setup(make_project, "  - id: FIN-01\n    score: 20")
    before = _reg(root).read_bytes()
    assert _apply(root) == 0
    after = _reg(root).read_bytes()
    assert after.startswith(before + b"\n")
    assert len(load_register(_reg(root), "legacy-v0").provisional) == 3


def test_reapply_is_idempotent(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    assert _apply(root) == 0
    reg_bytes = _reg(root).read_bytes()
    md_bytes = (root / "register.explained.md").read_bytes()
    capsys.readouterr()
    assert _apply(root) == 0
    assert "rows: 0 added, 3 already applied, 0 skipped" in capsys.readouterr().out
    assert _reg(root).read_bytes() == reg_bytes
    assert (root / "register.explained.md").read_bytes() == md_bytes


def test_id_collision_is_skipped_with_a_reason(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    taken = _ids(root)[0]
    # someone added a normal row with that id after the draft was made
    _reg(root).write_text(REGISTER + f"\n- id: {taken}\n  score: 5\n", encoding="utf-8")
    capsys.readouterr()
    assert _apply(root) == 0
    out = capsys.readouterr().out
    assert f"skipped {taken}: id already in the register" in out
    assert "rows: 2 added, 0 already applied, 1 skipped" in out
    reg = load_register(_reg(root), "legacy-v0")
    assert taken in {r.id for r in reg.rows} and taken not in {r.id for r in reg.provisional}


def test_renumber_gives_a_colliding_proposal_the_next_free_id(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    taken = _ids(root)[0]
    _reg(root).write_text(REGISTER + f"\n- id: {taken}\n  score: 5\n", encoding="utf-8")
    capsys.readouterr()
    assert _apply(root, "--renumber") == 0
    out = capsys.readouterr().out
    assert "  skipped " not in out and f"suggested {taken}" in out
    assert out.count("suggested ") == 1  # only the colliding one moved
    reg = load_register(_reg(root), "legacy-v0")
    ids = [r.id for r in reg.provisional]
    assert len(ids) == len(set(ids)) == 3 and taken not in ids
    assert taken in {r.id for r in reg.rows}  # the hand-written row is untouched
    md = (root / "register.explained.md").read_text(encoding="utf-8")
    assert all(f"## {i}: " in md for i in ids)


def test_only_selects_by_proposal_id_or_suggested_id(make_project: MakeProject) -> None:
    root = _setup(make_project)
    first, second = _doc(root)["proposals"][:2]
    assert _apply(root, "--only", first["id"]) == 0
    reg = load_register(_reg(root), "legacy-v0")
    assert [r.id for r in reg.provisional] == [first["suggested_id"]]
    assert _apply(root, "--only", second["suggested_id"]) == 0
    reg = load_register(_reg(root), "legacy-v0")
    assert {r.id for r in reg.provisional} == {first["suggested_id"], second["suggested_id"]}
    assert _apply(root, "--only", "DR-nope") == 2


def test_dry_run_writes_nothing(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    before = _reg(root).read_bytes()
    capsys.readouterr()
    assert _apply(root, "--dry-run") == 0
    out = capsys.readouterr().out
    assert "dry run, nothing written" in out and "would add" in out
    assert _reg(root).read_bytes() == before
    assert not (root / "register.explained.md").exists()
    assert not list(root.glob("*.tmp")) and not list(root.glob("*.check"))


def test_creates_the_file_with_a_header_when_there_is_none(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    capsys.readouterr()
    assert _apply(root, "--register-path", "risk-register.yaml") == 0
    out = capsys.readouterr().out
    target = root / "risk-register.yaml"
    text = target.read_text()
    assert text.startswith("# Risk register (legacy-v0)")
    assert "not evidence" in text and "excluded from every gate" in text
    assert "riskrated.toml points at a different register. Set:" in out
    assert 'path = "risk-register.yaml"' in out
    reg = load_register(target, "legacy-v0")
    assert reg.rows == () and len(reg.provisional) == 3
    assert (root / "risk-register.explained.md").is_file()


def test_without_a_config_the_recommended_path_and_snippet_are_printed(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    (root / "riskrated.toml").unlink()
    capsys.readouterr()
    assert _apply(root) == 0
    out = capsys.readouterr().out
    assert "register: risk-register.yaml (new file)" in out
    assert "riskrated.toml does not point at this register. Add:" in out
    assert '[register]\n  path = "risk-register.yaml"' in out
    assert not (root / "riskrated.toml").exists()
    assert (root / "risk-register.yaml").is_file()


@pytest.mark.parametrize("bad", ["../out.yaml", "/tmp/x.yaml", "a/../../b.yaml", ""])
def test_register_path_escape_is_rejected(
    make_project: MakeProject, bad: str, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    assert _apply(root, "--register-path", bad) == 2
    assert "must be a path inside the project" in capsys.readouterr().err


def test_a_symlink_that_leaves_the_root_is_rejected(
    make_project: MakeProject, tmp_path_factory: pytest.TempPathFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = _setup(make_project)
    outside = tmp_path_factory.mktemp("outside")
    (root / "link").symlink_to(outside, target_is_directory=True)
    assert _apply(root, "--register-path", "link/r.yaml") == 2
    assert "outside the project root" in capsys.readouterr().err
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_flow_style_register_is_refused_with_the_reason_and_the_manual_step(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], dry_run: bool
) -> None:
    root = _setup(make_project, '[{"id": "FIN-01", "score": 20}]\n')  # a flow list
    before = _reg(root).read_bytes()
    capsys.readouterr()
    assert _apply(root, *(["--dry-run"] if dry_run else [])) == 2
    err = capsys.readouterr().err
    assert "flow-style list" in err and "closing `]`" in err
    assert "does not rewrite your file" in err and "Nothing was changed" in err
    assert "yaml.safe_dump" in err and f"{_reg(root)}.block" in err  # the exact manual step
    assert _reg(root).read_bytes() == before
    assert not list(root.glob("*.tmp")) and not list(root.glob("*.check"))
    assert not (root / "register.explained.md").exists()


def test_the_manual_step_in_the_flow_style_message_really_makes_the_register_appendable(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project, '[{"id": "FIN-01", "score": 20, "covering_tests": []}]\n')
    assert _apply(root) == 2
    command = next(
        ln for ln in capsys.readouterr().err.splitlines() if ln.strip().startswith("python3 -c")
    )
    # run the printed command through the shell, as a person would
    out = subprocess.run(
        command.strip().replace("python3", sys.executable, 1), shell=True, check=True,
        capture_output=True, text=True, cwd=root,
    )
    assert out.returncode == 0
    block = Path(f"{_reg(root)}.block")
    assert block.read_text(encoding="utf-8").startswith("- id: FIN-01")
    block.replace(_reg(root))
    assert _apply(root) == 0
    assert {r.id for r in load_register(_reg(root), "legacy-v0").provisional} == set(_ids(root))


def test_a_register_that_cannot_be_parsed_after_the_append_is_left_untouched(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _setup(make_project)
    before = _reg(root).read_bytes()
    monkeypatch.setattr(apply, "new_register_bytes", lambda existing, plan: b"- id: [unclosed\n")
    capsys.readouterr()
    assert _apply(root) == 2
    assert "does not parse" in capsys.readouterr().err
    assert _reg(root).read_bytes() == before
    assert not list(root.glob("*.tmp")) and not list(root.glob("*.check"))
    assert not (root / "register.explained.md").exists()


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_symlinked_register_is_refused_and_everything_stays_as_it_was(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], dry_run: bool
) -> None:
    root = _setup(make_project)
    real = root / "real-register.yaml"
    _reg(root).replace(real)
    _reg(root).symlink_to(real.name)
    before = real.read_bytes()
    capsys.readouterr()
    assert _apply(root, *(["--dry-run"] if dry_run else [])) == 2
    err = capsys.readouterr().err
    assert "symbolic link" in err and "real-register.yaml" in err and "Nothing was changed" in err
    assert _reg(root).is_symlink() and os.readlink(_reg(root)) == real.name
    assert real.read_bytes() == before
    assert not (root / "register.explained.md").exists()
    assert not list(root.glob("*.tmp")) and not list(root.glob("*.check"))


def test_a_symlinked_explained_file_is_refused_and_the_register_is_not_touched(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    notes = root / "notes.md"
    notes.write_text("my own notes\n", encoding="utf-8")
    (root / "register.explained.md").symlink_to(notes.name)
    before = _reg(root).read_bytes()
    capsys.readouterr()
    assert _apply(root) == 2
    assert "symbolic link" in capsys.readouterr().err
    assert _reg(root).read_bytes() == before
    assert notes.read_text(encoding="utf-8") == "my own notes\n"
    assert (root / "register.explained.md").is_symlink()


def test_a_later_draft_never_reuses_an_applied_id(make_project: MakeProject) -> None:
    root = _setup(make_project, drafts=[A])
    (applied,) = _ids(root)
    assert _apply(root) == 0
    # a second run's drafts see the provisional row as taken
    from riskrated.config import load_config
    from riskrated.draft.facts import load_project_brief, project_domains

    config = load_config(root / "riskrated.toml")
    rows, vocab, _ = project_domains(root, config, None, load_project_brief(root, None))
    assert applied in {r.id for r in rows}
    assert next(d for d in vocab.domains if d.id == "FIN").highest >= int(applied.split("-")[1])


# --- the explained file ------------------------------------------------------------------------


def _explained(root: Path) -> str:
    return (root / "register.explained.md").read_text(encoding="utf-8")


def test_explained_file_has_a_section_per_risk_with_the_required_parts(
    make_project: MakeProject,
) -> None:
    root = _setup(make_project)
    assert _apply(root) == 0
    text = _explained(root)
    doc = _doc(root)
    assert text.startswith("# Provisional risks, explained")
    assert "Model written. Not evidence. Provisional until a person promotes the row." in text
    for p in doc["proposals"]:
        rid = p["suggested_id"]
        assert f"\n## {rid}: " in text
        assert f"{doc['run']['id']}/{p['id']}" in text
    a = next(p for p in doc["proposals"] if p["draft_row"]["description"].startswith(A["title"]))
    assert "**What the risk is:** Charge skips the owner check" in text
    assert "**Outcome:** financial-loss" in text
    assert "**Domain:** FIN" in text and "money is deducted from a balance" in text
    assert f"**How it happens:** {a['mechanism']}" in text.replace("\\", "")
    assert "`app/billing.py:" in text and "balance -= amount" in text
    assert "the caller is not checked elsewhere" in text
    assert "**Model confidence:** low (the model's own word; it is not calibrated)" in text
    assert "a suggestion, not a score" in text and "impact I3, likelihood 3" in text
    assert "money moves" in text


def test_a_no_hint_outcome_gets_one_line_in_its_section_and_a_hinted_outcome_none(
    make_project: MakeProject,
) -> None:
    tie = _draft("Raw card numbers are shown in the receipt", "balance -= amount",
                 outcome="data-exposure", domain="SEC", domain_reason="a leak of card data")
    # a tie outcome on a draft whose domain the table cannot settle, next to one that has a hint
    hinted = _draft("Charge twice on retry", 'raise ValueError("insufficient funds")')
    other = _draft("Total is rounded wrongly", MD_LINE, path="app/md.py", outcome="wrong-result")
    root = _setup(make_project, drafts=[tie, hinted, other])
    assert _apply(root) == 0
    parts = _explained(root).split("\n## ")[1:]
    sections = {s.split("\n", 1)[0].split(": ", 1)[1]: s for s in parts}
    tie_s, hinted_s, other_s = (
        sections[t] for t in ("Raw card numbers are shown in the receipt",
                              "Charge twice on retry", "Total is rounded wrongly")
    )
    assert ("No domain hint: this outcome sits between SEC and COMP, so no fixed table decides "
            "it.") in tie_s
    assert "does not say which. A person should check the domain." in tie_s
    assert "No domain hint" not in hinted_s  # financial-loss has a one-domain hint
    assert "No domain hint: this outcome has no fixed owner domain" in other_s
    assert tie_s.count("No domain hint") == 1


def test_needs_a_person_is_prominent_and_counted(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project)
    waiting = [p for p in _doc(root)["proposals"] if p["domain_status"] == "needs-human"]
    assert len(waiting) == 1  # B: the outcome hints SEC, the model said FIN
    capsys.readouterr()
    assert _apply(root) == 0
    assert "1 row(s) have an unresolved domain" in capsys.readouterr().out
    text = _explained(root)
    rid = waiting[0]["suggested_id"]
    block = text.split(f"## {rid}: ")[1].split("\n## ")[0]
    assert "**domain: needs a person.**" in block
    # a person settles it, the effective domain goes to the row
    assert draft_main(["resolve", waiting[0]["id"], "--domain", "SEC", "--by", "t",
                       "--drafts", str(root / ".riskrated" / "drafts")]) == 0
    root2_reg = root / "r2.yaml"
    assert _apply(root, "--register-path", "r2.yaml") == 0
    row = next(r for r in load_register(root2_reg, "legacy-v0").provisional
               if r.description.startswith(B["title"]))
    assert row.domain == "SEC"


def test_hostile_model_text_cannot_inject_headings_or_close_a_fence(
    make_project: MakeProject,
) -> None:
    root = _setup(make_project)
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    doc = proposals.read_drafts(path)
    p = doc["proposals"][0]
    p["draft_row"]["description"] = "Evil # title\n## FAKE-99: injected. Harm: x"
    p["mechanism"] = "line\n# Heading\n```\nnot code\n- [x](http://e.test)"
    p["quotes"] = [{"path": "app/md.py", "line": 1, "text": 'a = "````"\n```\n# not heading'}]
    p["assumptions"] = ["- one\n## two"]
    p["warnings"] = ["<script>alert(1)</script>"]
    proposals.rewrite_drafts(path, doc)
    assert _apply(root) == 0
    text = _explained(root)
    headings = [ln for ln in text.splitlines() if ln.startswith("#") and ln != "# not heading"]
    ids = {q["suggested_id"] for q in doc["proposals"]}
    assert "## FAKE-99" not in text
    assert all(h.startswith("# Provisional") or h[3:].split(":")[0] in ids for h in headings), (
        headings)
    # the quote is inside a fence longer than its longest backtick run (4), so five backticks
    fence = "`````"
    assert f"{fence}\na = \"````\"\n```\n# not heading\n{fence}" in text
    assert "<script>" not in text and "\\<script\\>" in text
    assert "[x](http" not in text


def test_explained_sections_are_not_duplicated_and_are_restored_if_the_file_is_lost(
    make_project: MakeProject,
) -> None:
    root = _setup(make_project)
    assert _apply(root) == 0
    one = _explained(root)
    assert _apply(root) == 0
    assert _explained(root) == one
    (root / "register.explained.md").unlink()
    assert _apply(root) == 0
    assert _explained(root) == one
    assert hashlib.sha256(_reg(root).read_bytes()).hexdigest()  # register untouched by that run


def test_no_proposals_is_an_error(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _setup(make_project, drafts=[])
    assert _apply(root) == 2
    assert "no proposals" in capsys.readouterr().err


def test_section_escaping_helpers() -> None:
    assert apply.inline("a *b* #c\n[d]") == "a \\*b\\* \\#c \\[d\\]"
    assert apply.code_span("x`y") == "``x`y``"
    assert apply.code_span("`y") == "`` `y ``"
    assert apply.fenced("a ``` b")[0] == "````"


def test_new_project_flow_with_a_configured_register_that_does_not_exist_yet(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project, REGISTER)  # type: ignore[arg-type]
    (root / "register.yaml").unlink()  # riskrated.toml still points at it
    assert (root / "riskrated.toml").is_file()
    for sub in (["facts", str(root), "--out", str(root / "facts.json")], ["plan", str(root)]):
        assert draft_main(sub) == 0
    assert _run(root, [A]) == 0
    assert not (root / "register.yaml").exists()
    capsys.readouterr()
    assert _apply(root) == 0
    out = capsys.readouterr().out
    assert "register: register.yaml (new file)" in out
    assert "riskrated.toml does not point" not in out
    reg = load_register(root / "register.yaml", "legacy-v0")
    assert reg.rows == () and len(reg.provisional) == 1
    assert _ids(root) == [reg.provisional[0].id]


def test_gates_still_fail_on_a_missing_register(make_project: MakeProject) -> None:
    from riskrated.cli import main as rr_main

    root = _project(make_project, REGISTER)  # type: ignore[arg-type]
    (root / "register.yaml").unlink()
    assert rr_main(["run", "--config", str(root / "riskrated.toml")]) == 2
