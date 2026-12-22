"""`rr ci pr` and waivers: a change that adds or extends one is a gate-control change and is
counted in the pull-request comment as `new waivers: N` (invented project, invented records)."""

from __future__ import annotations

import json
from pathlib import Path

from riskrated.config import load_config
from riskrated.pipeline import formats, runner, waivers
from riskrated.pipeline.model import CiReport
from riskrated.pipeline.settings import parse_ci_settings

# The fixtures are the ones of the gate-control tests: an invented shop with a clean base branch.
from .test_ci_pr_gate_control import _blocking, _edit, _git, _pr, _rr, repo, template  # noqa: F401

QUICKSTART = Path(__file__).resolve().parent.parent / "docs" / "examples" / "quickstart"


def record(**over: str) -> dict[str, str]:
    rec = {
        "gap": "shopkit/queries.py::licensed::sql1#trace:database-evaluated",
        "kind": "waived",
        "register_row": "PRC-01",
        "reviewer": "ana",
        "date": "2026-12-01",
        "independence": "did not write the query",
        "justification": "row filter is covered by the integration suite",
        "expires": "2027-02-01",
        "source_hash": "0123456789ab",
    }
    rec.update(over)
    return rec


def file_text(*records: dict[str, str]) -> str:
    return json.dumps({"schema_version": 1, "dispositions": list(records)})


def test_new_waivers_compares_with_the_base_copy(tmp_path: Path) -> None:
    (tmp_path / "d.json").write_text(
        file_text(
            record(),  # unchanged
            record(gap="a.py::f::sql1#trace:database-evaluated"),  # new
            record(gap="b.py::g::sql1#trace:database-evaluated", expires="2027-06-01"),  # extended
            record(gap="c.py::h::sql1#trace:database-evaluated", source_hash="ffffffffffff"),
            record(gap="d.py::k::1#C1", kind="requirement-test-added"),  # not a waiver
        )
    )
    base = file_text(
        record(),
        record(gap="b.py::g::sql1#trace:database-evaluated", expires="2027-02-01"),
        record(gap="c.py::h::sql1#trace:database-evaluated"),
        record(gap="gone.py::x::sql1#trace:database-evaluated"),  # removed: never "new"
    )
    found = waivers.new_waivers(tmp_path, ["d.json"], lambda _f: base)
    assert [w.gap.split("::")[0] for w in found] == ["a.py", "b.py", "c.py"]
    assert found[1].expires == "2027-06-01"  # an extension is a new waiver
    # no base copy at all: every waiver in the head is new
    assert len(waivers.new_waivers(tmp_path, ["d.json"], lambda _f: None)) == 5 - 1
    # a head file that is missing or not JSON holds none (the gate that reads it reports it)
    assert waivers.new_waivers(tmp_path, ["absent.json"], lambda _f: None) == []
    (tmp_path / "bad.json").write_text("{")
    assert waivers.new_waivers(tmp_path, ["bad.json"], lambda _f: None) == []


def test_dispositions_files_named_by_any_gate_are_gate_control(tmp_path: Path) -> None:
    config = load_config(QUICKSTART / "riskrated.toml")
    settings = parse_ci_settings({"ci": {}})
    assert settings is not None
    toml = tmp_path / "riskrated.toml"
    toml.write_text(
        '[tracing]\ndispositions = "vv\\\\trace.json"\n\n[authz]\ndispositions = "a.json"\n\n'
        '[mutation]\ndispositions = "m.json"\n',
        encoding="utf-8",
    )
    assert waivers.disposition_files(toml, "scan.json") == [
        "a.json", "m.json", "scan.json", "vv/trace.json"]
    assert {"scan.json"} <= runner.gate_control_files(config, parse_ci_settings(
        {"ci": {"scan": {"root": "src", "dispositions": "scan.json"}}}) or settings)


def _report(new: list[dict[str, str]] | None) -> CiReport:
    return CiReport(mode="pr", project="p", sha="a" * 40, stage="enforced", base="main",
                    changed_files=1, fail_on="touched", new_waivers=new)


def test_pr_comment_lists_new_waivers_and_the_count() -> None:
    w = waivers.Waiver("a.py::f::sql1#trace:database-evaluated", "2027-02-01", "0123456789ab",
                       "ana", "covered by the | integration suite", "d.json")
    md = formats.render_markdown(_report([w.to_dict()]))
    assert "new waivers: 1" in md
    assert "until 2027-02-01, by ana" in md
    assert "covered by the \\| integration suite" in md  # repository text is escaped
    assert "new waivers: 0" in formats.render_markdown(_report([]))
    assert "new waivers" not in formats.render_markdown(CiReport(
        mode="gate", project="p", sha="a" * 40, stage="enforced", base=None, changed_files=None,
        fail_on="any"))
    assert _report([w.to_dict()]).to_dict()["counts"]["new_waivers"] == 1


def _enable(root: Path) -> None:
    _edit(root, "riskrated.toml", "[ci]\n",
          '[tracing]\ndispositions = "riskrated.waivers.json"\n\n[ci]\n')
    _rr(root, "baseline", "update", "--base-ref", "main")


def test_a_pr_that_adds_a_waiver_is_gate_control_and_is_counted(repo: Path) -> None:  # noqa: F811
    _enable(repo)
    (repo / "riskrated.waivers.json").write_text(file_text(record()), encoding="utf-8")
    code, result = _pr(repo)
    assert result["new_waivers"] == [{
        "gap": record()["gap"], "expires": "2027-02-01", "source_hash": "0123456789ab",
        "reviewer": "ana", "reason": "row filter is covered by the integration suite",
        "file": "riskrated.waivers.json",
    }]
    summary = (repo / ".riskrated/ci/summary.md").read_text()
    assert "new waivers: 1" in summary
    config_step = next(s for s in result["steps"] if s["name"] == "config")  # type: ignore[attr-defined]
    assert any("riskrated.waivers.json" in n for n in config_step["notes"])
    assert code == 0, _blocking(result)  # a waiver is reviewed, not itself a finding


def test_a_later_pr_that_only_edits_the_text_adds_no_new_waiver(repo: Path) -> None:  # noqa: F811
    _enable(repo)
    (repo / "riskrated.waivers.json").write_text(file_text(record()), encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "waive")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--ff-only", "feature")
    _git(repo, "checkout", "-qb", "second")
    (repo / "riskrated.waivers.json").write_text(
        file_text(record(justification="rewritten wording")), encoding="utf-8")
    _, result = _pr(repo)
    assert result["new_waivers"] == []
    assert "new waivers: 0" in (repo / ".riskrated/ci/summary.md").read_text()
