"""Register domains: the vocabulary, the id convention, brief overrides, validation, and `rr draft`
end to end (recorded `file` provider responses, no network)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from riskrated.config import load_config
from riskrated.draft.cli import main as draft_main
from riskrated.draft.context import CONTEXT_FILE, load_brief, write_template
from riskrated.draft.domains import resolve_vocabulary, suggest_ids
from riskrated.draft.evaluate import evaluate
from riskrated.draft.facts import build_facts
from riskrated.draft.model import (
    DEFAULT_DOMAINS,
    DraftError,
    ExistingRow,
    Facts,
    parse_batch,
    response_json_schema,
)
from riskrated.draft.proposals import read_drafts, render_show
from riskrated.standards.yamlio import load_strict_yaml

from ..conftest import MakeProject, good_row
from .test_cli_flow import BILLING, GOOD, INVENTED_QUOTE

DEFAULT_IDS = ["FIN", "SEC", "AUD", "OPS", "PROC", "AVAIL", "COMP", "ENV"]


def row(rid: str, domain: str | None) -> ExistingRow:
    return ExistingRow(id=rid, description="d", domain=domain)


# --- vocabulary --------------------------------------------------------------------------


def test_default_vocabulary_has_the_eight_domains_with_short_one_line_definitions() -> None:
    vocab, notes = resolve_vocabulary([])
    assert list(vocab.ids()) == DEFAULT_IDS == [i for i, _ in DEFAULT_DOMAINS]
    assert vocab.source == "default" and vocab.id_scheme == "prefix-is-domain"
    for d in vocab.domains:
        assert d.definition.endswith(".") and "\n" not in d.definition and d.highest == 0
        assert d.source == "default"
        assert 2 <= d.definition.count(". ") + 1 <= 5 and len(d.definition) <= 600
        assert "Boundary rule:" in d.definition and "not belong here" in d.definition
        assert "\u2014" not in d.definition and "\u2013" not in d.definition
    assert notes == []


def test_register_domains_are_used_verbatim_and_next_ids_learned() -> None:
    rows = [row("SEC-36", "SEC"), row("SEC-37", "SEC"), row("SEC-02", "SEC"),
            row("FIN-09", "FIN"), row("AVL-01", "AVL"), row("COMP-02", None)]
    vocab, notes = resolve_vocabulary(rows, labels={"AVL": "Availability"})
    assert sorted(vocab.ids()) == ["AVL", "FIN", "SEC"]  # not the defaults; AVL is not AVAIL
    by_id = {d.id: d for d in vocab.domains}
    assert by_id["SEC"].highest == 37 and by_id["FIN"].highest == 9 and by_id["AVL"].highest == 1
    assert by_id["AVL"].definition == "Availability."
    assert by_id["SEC"].definition.startswith("Who may do what")  # a default definition fits
    assert by_id["SEC"].source == "register" and by_id["AVL"].source == "register"
    assert vocab.source == "register" and vocab.id_scheme == "prefix-is-domain"
    assert vocab.id_width == 2
    assert any("existing register" in n for n in notes)
    assert suggest_ids(vocab, ["SEC", "SEC", "FIN", "AVL"]) == [
        "SEC-38", "SEC-39", "FIN-10", "AVL-02"]


def test_a_domain_the_register_has_no_ids_for_starts_at_one() -> None:
    brief_vocab, _ = resolve_vocabulary([])
    assert suggest_ids(brief_vocab, ["OPS", "OPS"]) == ["OPS-01", "OPS-02"]


def test_a_row_without_a_domain_still_counts_toward_its_prefix() -> None:
    vocab, _ = resolve_vocabulary([row("FIN-01", "FIN"), row("FIN-02", None), row("SEC-1", "SEC")])
    assert {d.id: d.highest for d in vocab.domains} == {"FIN": 2, "SEC": 1}


def test_width_follows_the_register_and_grows_past_it() -> None:
    vocab, _ = resolve_vocabulary([row("SEC-098", "SEC"), row("SEC-099", "SEC")])
    assert vocab.id_width == 3
    assert suggest_ids(vocab, ["SEC", "SEC"]) == ["SEC-100", "SEC-101"]
    unpadded, _ = resolve_vocabulary([row("SEC-8", "SEC"), row("SEC-9", "SEC")])
    assert suggest_ids(unpadded, ["SEC", "SEC"]) == ["SEC-10", "SEC-11"]


def test_no_id_is_suggested_when_the_register_does_not_use_the_convention() -> None:
    vocab, notes = resolve_vocabulary([row("R-1", "FIN"), row("FIN-02", "FIN")])
    assert vocab.id_scheme == "unknown"
    assert suggest_ids(vocab, ["FIN"]) == [None]
    assert any("no register id is suggested" in n and "R-1" in n for n in notes)
    other, _ = resolve_vocabulary([row("SEC-01", "FIN")])  # prefix is not the domain
    assert other.id_scheme == "unknown"


def test_unusable_register_domains_are_left_out_with_a_note() -> None:
    vocab, notes = resolve_vocabulary([row("A-1", "Security Review"), row("FIN-1", "FIN")])
    assert vocab.ids() == ("FIN",)
    assert any("Security Review" in n for n in notes)
    none, notes = resolve_vocabulary([row("X-1", "has space")])
    assert none.source == "default" and any("default domains" in n for n in notes)


def test_a_brief_overrides_everything_and_notes_what_it_leaves_out(tmp_path: Path) -> None:
    brief = load_brief_text(tmp_path, "domains:\n  - {id: SEC, definition: Who may do what.}\n"
                           "  - {id: BIZ, definition: Business rules.}\n")
    vocab, notes = resolve_vocabulary([row("SEC-3", "SEC"), row("FIN-1", "FIN")], brief.domains)
    assert vocab.ids() == ("SEC", "BIZ") and vocab.source == "brief"
    assert {d.id: d.highest for d in vocab.domains} == {"SEC": 3, "BIZ": 0}
    assert any("leaves out" in n and "FIN" in n for n in notes)


def load_brief_text(tmp_path: Path, text: str) -> Any:
    (tmp_path / CONTEXT_FILE).write_text(text, encoding="utf-8")
    return load_brief(tmp_path / CONTEXT_FILE)


@pytest.mark.parametrize(
    ("text", "needle"),
    [
        ("domains: nope\n", "must be a list"),
        ("domains:\n  - {id: sec, definition: x}\n", "id must match"),
        ("domains:\n  - {id: S, definition: x}\n", "id must match"),
        ("domains:\n  - {id: SEC}\n", "definition"),
        ("domains:\n  - {id: SEC, definition: x, extra: 1}\n", "unknown key"),
        ("domains:\n  - {id: SEC, definition: x}\n  - {id: SEC, definition: y}\n", "twice"),
        ('domains:\n  - {id: SEC, definition: "a\\nb"}\n', "one line"),
        ("domains:\n" + "".join(f"  - {{id: D{i:02d}, definition: x}}\n" for i in range(17)),
         "at most 16"),
    ],
)
def test_bad_brief_domains_are_errors(tmp_path: Path, text: str, needle: str) -> None:
    with pytest.raises(DraftError, match=needle):
        load_brief_text(tmp_path, text)


def test_the_brief_template_documents_domains_and_still_loads(tmp_path: Path) -> None:
    write_template(tmp_path / CONTEXT_FILE)
    assert "domains:" in (tmp_path / CONTEXT_FILE).read_text(encoding="utf-8")
    assert load_brief(tmp_path / CONTEXT_FILE).domains == ()


# --- facts, schema, parsing --------------------------------------------------------------


def test_facts_carry_the_vocabulary_and_round_trip(
    make_project: MakeProject,
) -> None:
    cfg = make_project([good_row(id="FIN-07"), good_row(id="SEC-37", domain="SEC")])
    facts = build_facts(cfg.parent, config=load_config(cfg))
    assert facts.domains.ids() == ("FIN", "SEC") and facts.domains.source == "register"
    assert Facts.from_dict(json.loads(json.dumps(facts.to_dict()))) == facts
    legacy = facts.to_dict()
    del legacy["domains"]
    with pytest.raises(DraftError, match="rebuild"):
        Facts.from_dict(legacy)


def test_config_domain_labels_describe_register_domains(make_project: MakeProject) -> None:
    cfg = make_project([good_row(id="AVL-01", domain="AVL")], extra='\n[domains]\nAVL = "Uptime"\n')
    facts = build_facts(cfg.parent, config=load_config(cfg))
    assert facts.domains.domains[0].definition == "Uptime."


def test_schema_closes_the_domain_set_and_requires_the_fields() -> None:
    schema = response_json_schema(["o"], ["FIN", "SEC"])
    draft = schema["properties"]["drafts"]["items"]
    assert draft["properties"]["domain"] == {"enum": ["FIN", "SEC"]}
    assert "domain" in draft["required"] and "domain_reason" in draft["required"]
    assert "id" not in draft["properties"]  # the model is never asked for a register id


def test_parse_requires_domain_and_refuses_a_model_supplied_id() -> None:
    no_domain = {k: v for k, v in GOOD.items() if k != "domain"}
    with pytest.raises(DraftError, match="missing `domain`"):
        parse_batch({"drafts": [no_domain]})
    no_reason = {k: v for k, v in GOOD.items() if k != "domain_reason"}
    with pytest.raises(DraftError, match="missing `domain_reason`"):
        parse_batch({"drafts": [no_reason]})
    with pytest.raises(DraftError, match="unknown key.*id"):
        parse_batch({"drafts": [{**GOOD, "id": "FIN-99"}]})
    with pytest.raises(DraftError, match="domain must be a string"):
        parse_batch({"drafts": [{**GOOD, "domain": 3}]})


# --- the validator -----------------------------------------------------------------------


def _project(make_project: MakeProject, rows: list[dict[str, Any]] | None = None) -> Path:
    cfg = make_project(rows)
    (cfg.parent / "app" / "billing.py").write_text(BILLING, encoding="utf-8")
    return cfg.parent


def _responses(root: Path, drafts: list[dict[str, Any]]) -> Path:
    d = root / "responses"
    d.mkdir(exist_ok=True)
    (d / "default.json").write_text(
        json.dumps({"_model": "test-model-1", "drafts": drafts}), encoding="utf-8")
    return d


def _run(root: Path, drafts: list[dict[str, Any]], *extra: str) -> int:
    return draft_main(["run", str(root), "--provider", "file", "--responses",
                       str(_responses(root, drafts)), "--allow", "app/**",
                       "--component", "app", *extra])


def _doc(root: Path) -> dict[str, Any]:
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    return read_drafts(path)


@pytest.mark.parametrize(
    ("changes", "needle"),
    [
        ({"domain": "LEGAL"}, "domain 'LEGAL' is not in the domain vocabulary"),
        ({"domain": "fin"}, "domain 'fin' is not in the domain vocabulary"),
        ({"domain": ""}, "is not in the domain vocabulary"),
        ({"domain_reason": "  "}, "domain_reason must not be empty"),
        ({"domain_reason": "line one\nline two"}, "domain_reason must be one line"),
        ({"domain_reason": "x" * 301}, "domain_reason is 301 characters"),
        ({"domain_reason": "The code is compliant with the rule"}, "domain_reason: compliance"),
    ],
)
def test_a_bad_domain_rejects_the_draft_and_lists_the_reason(
    make_project: MakeProject, changes: dict[str, Any], needle: str
) -> None:
    root = _project(make_project)
    assert _run(root, [{**GOOD, **changes}]) == 0
    doc = _doc(root)
    assert doc["proposals"] == []
    assert needle in " ".join(doc["rejected"][0]["reasons"])


def test_the_model_cannot_coin_a_domain_the_register_does_not_have(
    make_project: MakeProject,
) -> None:
    root = _project(make_project)  # the register's only domain is FIN
    assert _run(root, [{**GOOD, "domain": "SEC"}]) == 0
    reasons = " ".join(_doc(root)["rejected"][0]["reasons"])
    assert "domain 'SEC'" in reasons and "(FIN)" in reasons


# --- proposals, show, register ids -------------------------------------------------------


def test_proposals_carry_domain_and_the_suggested_next_id(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [good_row(id="FIN-01"), good_row(id="FIN-17"), good_row(id="SEC-37", domain="SEC")]
    root = _project(make_project, rows)
    second = {**GOOD, "title": "Refund path skips the owner check",
              "quotes": [{"path": "app/billing.py", "text": "raise ValueError"}]}
    third = {**GOOD, "title": "Charge is not audited", "domain": "SEC",
             "domain_reason": "no caller check"}
    assert _run(root, [GOOD, second, third]) == 0
    doc = _doc(root)
    assert doc["domains"]["source"] == "register"
    assert [d["id"] for d in doc["domains"]["domains"]] == ["FIN", "SEC"]
    ids = {p["domain"]: [] for p in doc["proposals"]}
    for p in doc["proposals"]:
        ids[p["domain"]].append(p["suggested_id"])
        assert p["draft_row"]["domain"] == p["domain"]
        assert p["draft_row"]["id"] == p["suggested_id"]
        assert p["domain_reason"] and "\n" not in p["domain_reason"]
        assert p["draft_row"]["impact_class"] is None  # ratings stay with the person
    assert sorted(ids["FIN"]) == ["FIN-18", "FIN-19"]  # counted up, no collision
    assert ids["SEC"] == ["SEC-38"]
    assert len({p["suggested_id"] for p in doc["proposals"]}) == 3
    capsys.readouterr()
    assert draft_main(["show", str(root / ".riskrated" / "drafts")]) == 0
    out = capsys.readouterr().out
    assert "Domains (register): FIN [register], SEC [register]" in out
    assert re.search(r"domain: FIN \(FIN-1[89]\): money is deducted", out)
    assert "domain: SEC (SEC-38): no caller check" in out


def test_register_flag_gives_the_domains_and_the_next_ids(
    make_project: MakeProject, tmp_path: Path
) -> None:
    root = _project(make_project)
    other = tmp_path / "other-register.yaml"
    other.write_text(json.dumps([good_row(id="OPS-04", domain="OPS"),
                                 good_row(id="FIN-02")]), encoding="utf-8")
    facts = build_facts(root, register_path=other)
    assert sorted(facts.domains.ids()) == ["FIN", "OPS"]
    assert _run(root, [{**GOOD, "domain": "OPS", "domain_reason": "config"}],
                "--register", str(other)) == 0
    [p] = _doc(root)["proposals"]
    assert p["suggested_id"] == "OPS-05" and p["draft_row"]["id"] == "OPS-05"


def test_no_register_id_is_suggested_when_ids_do_not_follow_the_convention(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project, [good_row(id="R-1", domain="FIN")])
    assert _run(root, [GOOD]) == 0
    [p] = _doc(root)["proposals"]
    assert p["suggested_id"] is None and p["draft_row"]["id"] is None
    capsys.readouterr()
    assert draft_main(["show", str(root / ".riskrated" / "drafts")]) == 0
    assert "no id suggested" in capsys.readouterr().out


def test_a_brief_can_override_the_vocabulary(make_project: MakeProject) -> None:
    root = _project(make_project)
    (root / CONTEXT_FILE).write_text(
        "domains:\n  - {id: BIZ, definition: Business rules and pricing.}\n", encoding="utf-8")
    assert _run(root, [{**GOOD, "domain": "BIZ", "domain_reason": "pricing"}]) == 0
    doc = _doc(root)
    assert doc["domains"]["source"] == "brief"
    [p] = doc["proposals"]
    assert p["domain"] == "BIZ" and p["suggested_id"] == "BIZ-01"


def test_the_prompt_lists_the_domains_and_never_a_next_id(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project, [good_row(id="FIN-17")])
    facts_path = root / "facts.json"
    assert draft_main(["facts", str(root), "--out", str(facts_path)]) == 0
    capsys.readouterr()
    assert draft_main(["prompt", "--facts", str(facts_path), "--root", str(root),
                       "--component", "app"]) == 0
    req = json.loads(capsys.readouterr().out)
    user = req["messages"][1]["content"]
    assert "## Risk domains (use these ids)\n- FIN: " in user
    assert "FIN-18" not in user  # ids are the tool's job
    assert req["response_schema"]["properties"]["drafts"]["items"]["properties"]["domain"] == {
        "enum": ["FIN"]}


def test_old_proposal_files_without_domains_still_show(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert _run(root, [GOOD]) == 0
    path = next((root / ".riskrated" / "drafts").glob("*/register-proposals.yaml"))
    doc = load_strict_yaml(path)
    del doc["domains"]
    for p in doc["proposals"]:
        for key in ("domain", "domain_reason", "suggested_id"):
            del p[key]
    text = render_show(doc, reveal=False, stale=[])
    assert "domain:" not in text and "PROPOSED" in text


def test_proposal_draft_row_keeps_every_key_rr_plan_apply_writes(
    make_project: MakeProject,
) -> None:
    # `rr plan apply` writes draft_row {description, implementation, impact_class, likelihood,
    # covering_tests} (plan/generate.py); the new keys only add to that shape.
    root = _project(make_project)
    assert _run(root, [GOOD]) == 0
    [p] = _doc(root)["proposals"]
    assert {"description", "implementation", "impact_class", "likelihood",
            "covering_tests"} <= set(p["draft_row"])
    assert set(p["draft_row"]) - {"description", "implementation", "impact_class", "likelihood",
                                  "covering_tests"} == {"id", "domain"}


def test_enriching_a_plan_apply_row_adds_a_domain_and_ignores_none_it_lacks(
    make_project: MakeProject,
) -> None:
    root = _project(make_project)
    plan_out = root / "plan-proposals.yaml"
    plan_out.write_text(json.dumps({
        "schema": "rr-standards-proposals",
        "proposals": [{
            "id": "P-1", "kind": "add_row",
            "draft_row": {
                "description": "UNRATED: guard decision(s) in charge deny or assert",
                "implementation": ["app/billing.py::charge"],
                "impact_class": None, "likelihood": None, "covering_tests": [],
            },
        }],
    }), encoding="utf-8")
    assert _run(root, [GOOD], "--enrich", str(plan_out)) == 0
    [p] = _doc(root)["proposals"]
    assert p["enriches"] == "P-1" and p["domain"] == "FIN"


def test_a_rejected_run_does_not_use_up_ids(make_project: MakeProject) -> None:
    root = _project(make_project, [good_row(id="FIN-17")])
    assert _run(root, [INVENTED_QUOTE, GOOD]) == 0
    [p] = _doc(root)["proposals"]
    assert p["suggested_id"] == "FIN-18"


# --- eval: domain agreement --------------------------------------------------------------


def _eval_docs(domain_by_file: dict[str, str | None]) -> list[dict[str, Any]]:
    proposals = []
    for n, (path, domain) in enumerate(domain_by_file.items()):
        p: dict[str, Any] = {"id": f"DR-{n}", "outcome": "financial-loss",
                             "draft_row": {"implementation": [f"{path}::f"]}}
        if domain is not None:
            p["domain"] = domain
        proposals.append(p)
    return [{"proposals": proposals, "rejected": []}]


def _gold(tmp_path: Path) -> Path:
    path = tmp_path / "gold.yaml"
    path.write_text(json.dumps([
        good_row(id="FIN-01", implementation=["a.py::x", "b.py"]),
        good_row(id="SEC-01", domain="SEC", implementation=["b.py"]),
        good_row(id="AUD-01", domain="AUD", implementation=["c.py"]),
        {k: v for k, v in good_row(id="COMP-02", implementation=["d.py"]).items()
         if k != "domain"},
        good_row(id="OPS-01", domain="OPS", implementation=["e.py"]),
    ]), encoding="utf-8")
    return path


def _eval(tmp_path: Path, files: dict[str, str | None], **thresholds: float) -> Any:
    return evaluate(
        _eval_docs(files), _gold(tmp_path), thresholds=thresholds or {"agreement_min": 0},
        thresholds_sha256="0" * 64, labels={}, raters=1,
    )


def test_domain_agreement_counts_drafts_matched_by_file(tmp_path: Path) -> None:
    report = _eval(tmp_path, {"a.py": "FIN", "b.py": "SEC", "c.py": "FIN", "d.py": "COMP",
                              "zzz.py": "FIN", "e.py": None})
    da = report.domain_agreement
    # a.py FIN=FIN agrees; b.py overlaps FIN and SEC and SEC is one of them (mixed); c.py says FIN
    # against AUD; d.py only overlaps a gold row with no domain; zzz.py overlaps nothing;
    # e.py has no domain at all
    assert (da.matched, da.agreed, da.mixed) == (3, 2, 1)
    assert da.value == pytest.approx(2 / 3)
    assert (da.unmatched, da.drafts_without_domain, da.gold_without_domain) == (2, 1, 1)
    assert da.disagreements == (
        {"draft": "DR-2", "draft_domain": "FIN", "gold_rows": ["AUD-01"],
         "gold_domains": ["AUD"]},)
    text = report.render()
    assert "domain agreement (file overlap, optional): 0.667" in text
    assert "not risk equivalence" in text and "DR-2 says FIN; gold AUD-01 say AUD" in text


def test_domain_agreement_json_adds_keys_and_keeps_the_old_ones(tmp_path: Path) -> None:
    report = _eval(tmp_path, {"a.py": "FIN"})
    doc = report.to_dict()
    for key in ("schema", "schema_version", "thresholds_sha256", "gold_rows", "gold_with_code",
                "drafts", "runs", "raters", "metrics", "missed"):
        assert key in doc
    assert [m["name"] for m in doc["metrics"]] == [
        "recall (file level)", "precision (lenient: real or partly)", "invented quote rate",
        "run to run agreement"]
    da = doc["domain_agreement"]
    assert da["value"] == 1.0 and da["matched"] == 1 and "not risk equivalence" in da["caveat"]
    assert da["threshold"] is None and da["passed"] is None


def test_domain_agreement_is_not_measured_when_no_draft_has_a_domain(tmp_path: Path) -> None:
    report = _eval(tmp_path, {"a.py": None})
    da = report.domain_agreement
    assert da.value is None and da.matched == 0 and da.drafts_without_domain == 1
    assert "domain agreement (file overlap, optional): not measured" in report.render()
    assert not report.failed


def test_domain_agreement_threshold_is_optional_and_gates_the_exit_code(
    tmp_path: Path,
) -> None:
    files = {"a.py": "FIN", "c.py": "FIN"}  # one agrees, one does not: 0.5
    ok = _eval(tmp_path, files, domain_agreement_min=0.5)
    assert ok.domain_agreement.passed is True and not ok.failed
    bad = _eval(tmp_path, files, domain_agreement_min=0.9)
    assert bad.domain_agreement.passed is False and bad.failed
    assert "FAIL" in bad.render()


def test_cli_eval_reports_domain_agreement_and_accepts_the_new_threshold_key(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    root = _project(make_project, [good_row(id="FIN-01", implementation=["app/billing.py"])])
    assert _run(root, [GOOD]) == 0
    run_dir = next((root / ".riskrated" / "drafts").iterdir())
    thresholds = tmp_path / "thresholds.yaml"
    thresholds.write_text("domain_agreement_min: 1.0\n", encoding="utf-8")
    capsys.readouterr()
    code = draft_main(["eval", "--gold", str(root / "register.yaml"), "--drafts", str(run_dir),
                       "--thresholds", str(thresholds), "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert code == 0 and doc["domain_agreement"]["value"] == 1.0
    assert doc["domain_agreement"]["threshold"] == 1.0 and doc["domain_agreement"]["passed"]
    thresholds.write_text("domain_agreement_min: 2\n", encoding="utf-8")
    assert draft_main(["eval", "--gold", str(root / "register.yaml"), "--drafts", str(run_dir),
                       "--thresholds", str(thresholds)]) == 2  # a threshold is a number in 0..1
