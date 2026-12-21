"""Control baseline (plan 01 5.6): every kind of loosening is caught, needs a change record,
and a stale or missing record, a stale head file, or a tampered file is red."""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.assurance.baseline import (
    Change,
    diff_components,
    parse_baseline,
    sha256_of,
)

from ..conftest import config_text
from .conftest import V2_EXTRA, MakeV2, T, lock_entry, requirement, rr, v2_row, write_lock

TWO_ROWS = [
    v2_row(),
    v2_row(
        id="FIN-02", impact_class="I2", likelihood=2, score=10, status="partial",
        covering_tests=[T + "test_alpha"],
    ),
]
TWO_REQS = [requirement(), requirement(id="REQ-2", rows=["FIN-02"])]
MUTATION_ON = V2_EXTRA + '\n[mode]\nmutation = "on"\n'


def _custom(high_requirement: str = "HR") -> str:
    rationale = '{ level = "R", rationale = "reported only for now" }'
    req = '{ level = "HR" }' if high_requirement == "HR" else rationale
    return f"""
[scoring]
model = "impact-led-v2"

[profile]
name = "custom"

[profile.cells.LOW]
validation_scenarios = {rationale}
[profile.cells.MEDIUM]
validation_scenarios = {rationale}
[profile.cells.HIGH]
requirement_tests = {req}
validation_scenarios = {{ level = "HR" }}
[profile.cells.CRITICAL]
requirement_tests = {{ level = "HR" }}
validation_scenarios = {{ level = "HR" }}

[requirements]
path = "requirements.yaml"
"""


def _register(cfg: Path) -> list[dict[str, Any]]:
    return json.loads((cfg.parent / "register.yaml").read_text())  # type: ignore[no-any-return]


def _write_register(cfg: Path, rows: list[dict[str, Any]]) -> None:
    (cfg.parent / "register.yaml").write_text(json.dumps(rows, indent=2))


def _edit_row(cfg: Path, rid: str, **over: Any) -> None:
    rows = _register(cfg)
    for row in rows:
        if row["id"] == rid:
            row.update(over)
    _write_register(cfg, rows)


def _set_toml(cfg: Path, extra: str, *, top: Callable[[str], str] | None = None) -> None:
    text = config_text(extra=extra)
    cfg.write_text(top(text) if top else text)


def _snapshot(cfg: Path, name: str = "base.json") -> Path:
    """Write the baseline for the current state and keep a copy as the protected 'base'."""
    assert rr(cfg, "baseline", "update") == 0
    base = cfg.parent / name
    shutil.copy(cfg.parent / "riskrated.baseline.json", base)
    return base


def _check(cfg: Path, base: Path) -> int:
    return rr(cfg, "check", "baseline", "--base", str(base))


def _refresh(cfg: Path) -> None:
    assert rr(cfg, "baseline", "update") == 0


# ------------------------------------------------------------------ loosening kinds


def _lower_matrix(cfg: Path) -> None:
    rows = "\n".join(
        f"{k} = {list(v)!r}".replace("'", '"')
        for k, v in {
            "I1": ("LOW", "LOW", "LOW", "LOW", "MEDIUM"),
            "I2": ("MEDIUM", "MEDIUM", "MEDIUM", "HIGH", "HIGH"),
            "I3": ("HIGH", "HIGH", "HIGH", "HIGH", "HIGH"),
            "I4": ("CRITICAL",) * 5,
        }.items()
    )
    _set_toml(cfg, V2_EXTRA.replace('[profile]', f"[scoring.matrix]\n{rows}\n\n[profile]"))


def _drop_validation_layer(cfg: Path) -> None:
    text = config_text(extra=V2_EXTRA)
    cut = text.index('[[layers]]\nname = "validation"')
    tail = text.index("[scoring]")
    cfg.write_text(text[:cut] + text[tail:])


def _move_register(cfg: Path) -> None:
    shutil.copy(cfg.parent / "register.yaml", cfg.parent / "moved.yaml")
    text = cfg.read_text().replace('path = "register.yaml"', 'path = "moved.yaml"')
    cfg.write_text(text)


def _ratchet_entry(cfg: Path) -> None:
    (cfg.parent / "riskrated.ratchet.json").write_text(json.dumps({
        "schema_version": 1, "schema_status": "provisional", "reason": "legacy",
        "accepted_by": "bob", "accepted": ["coverage: FIN-99 (score 20): missing x"],
    }))


def _weaken_criterion(cfg: Path) -> None:
    write_lock(cfg, [lock_entry("d1", ["REQ-1"])], criterion="masking")


def _drop_decision(cfg: Path) -> None:
    write_lock(cfg, [lock_entry("d1", ["REQ-1"])])


def _drop_decision_link(cfg: Path) -> None:
    write_lock(cfg, [lock_entry("d1", []), lock_entry("d2", ["REQ-1"])])


def _drop_requirement(cfg: Path) -> None:
    (cfg.parent / "requirements.yaml").write_text(json.dumps([requirement()]))


def _drop_requirement_test(cfg: Path) -> None:
    (cfg.parent / "requirements.yaml").write_text(
        json.dumps([requirement(tests=[]), requirement(id="REQ-2", rows=["FIN-02"])])
    )


def _drop_row(cfg: Path) -> None:
    _write_register(cfg, _register(cfg)[:1])


LOOSENINGS: list[tuple[str, str, Callable[[Path], None], str]] = [
    ("min_score raised", V2_EXTRA, lambda c: c.write_text(
        c.read_text().replace("min_score = 12", "min_score = 20")), "gate: min_score"),
    ("score lowered", V2_EXTRA, lambda c: _edit_row(c, "FIN-01", score=8), "score lowered"),
    ("impact class lowered", V2_EXTRA,
     lambda c: _edit_row(c, "FIN-01", impact_class="I2", score=10), "tier lowered"),
    ("status flipped to covered", V2_EXTRA,
     lambda c: _edit_row(c, "FIN-02", status="covered"), "status moved toward closed"),
    ("row removed", V2_EXTRA, _drop_row, "row removed"),
    ("matrix cell lowered", V2_EXTRA, _lower_matrix, "matrix cell"),
    ("profile cell lowered", _custom("HR"),
     lambda c: _set_toml(c, _custom("R")), "cell level"),
    ("stage to report-only", V2_EXTRA,
     lambda c: _set_toml(c, V2_EXTRA + '\n[mode]\nstage = "report-only"\n'), "stage"),
    ("mutation switched off", MUTATION_ON, lambda c: _set_toml(c, V2_EXTRA), "mutation"),
    ("layer removed", V2_EXTRA, _drop_validation_layer, "layer removed"),
    ("register source moved", V2_EXTRA, _move_register, "register source changed"),
    ("ratchet entry added", V2_EXTRA, _ratchet_entry, "accepted finding added"),
    ("requirement removed", V2_EXTRA, _drop_requirement, "requirement removed"),
    ("requirement test link removed", V2_EXTRA, _drop_requirement_test, "tests link removed"),
]


@pytest.mark.parametrize(
    "extra, mutate, needle", [(e, m, n) for _, e, m, n in LOOSENINGS],
    ids=[name for name, *_ in LOOSENINGS],
)
def test_each_loosening_needs_a_change_record(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], extra: str,
    mutate: Callable[[Path], None], needle: str,
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS, extra=extra)
    base = _snapshot(cfg)
    assert _check(cfg, base) == 0  # unchanged head against its own base is green
    capsys.readouterr()
    mutate(cfg)
    _refresh(cfg)  # the head's own baseline file is fresh; the loosening is still unrecorded
    assert _check(cfg, base) == 1
    out = capsys.readouterr().out
    assert "[loosening]" in out and needle in out
    assert "loosening without a change record" in out
    # recording the change with an approver makes it pass...
    assert rr(cfg, "baseline", "update", "--base", str(base), "--approver", "carol",
              "--reason", "intentional, reviewed in PR 42", "--date", "2025-02-01") == 0
    assert _check(cfg, base) == 0
    # ...and a record only covers the exact value it approved
    capsys.readouterr()


def test_loosening_without_approver_is_refused_by_update(make_v2: MakeV2) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)
    _drop_row(cfg)
    assert rr(cfg, "baseline", "update", "--base", str(base)) == 2


def test_stale_change_record_does_not_cover_a_later_edit(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)
    _edit_row(cfg, "FIN-02", status="covered")
    assert rr(cfg, "baseline", "update", "--base", str(base), "--approver", "carol",
              "--reason", "closed out", "--date", "2025-02-01") == 0
    assert _check(cfg, base) == 0
    _edit_row(cfg, "FIN-02", status="covered", score=3)  # edited again after approval
    assert rr(cfg, "baseline", "update") == 0  # refresh the file, keep the old record
    capsys.readouterr()
    assert _check(cfg, base) == 1
    assert "is stale: it approved value" in capsys.readouterr().out


def test_stale_head_file_is_red(make_v2: MakeV2, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)
    _edit_row(cfg, "FIN-02", description="reworded", score=11)  # head file now disagrees
    capsys.readouterr()
    assert _check(cfg, base) == 1
    assert "head baseline is stale: component rows" in capsys.readouterr().out


def test_missing_head_file_is_red_and_missing_base_is_a_tool_error(
    make_v2: MakeV2, tmp_path: Path
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)
    (cfg.parent / "riskrated.baseline.json").unlink()
    assert _check(cfg, base) == 1
    assert _check(cfg, tmp_path / "nope.json") == 2


def test_hand_edited_baseline_values_are_caught(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)
    data = json.loads(base.read_text())
    data["components"]["gate"]["value"]["min_score"] = 99  # lie about the base
    base.write_text(json.dumps(data))
    capsys.readouterr()
    assert _check(cfg, base) == 1
    assert "hand-edited baseline" in capsys.readouterr().out


def test_stage_comes_from_the_base_so_a_change_cannot_switch_itself_off(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)  # base stage: enforce
    _set_toml(cfg, V2_EXTRA + '\n[mode]\nstage = "report-only"\n')
    _refresh(cfg)
    assert _check(cfg, base) == 1  # head says report-only; the base governs
    # a base that is itself report-only reports the finding and exits 0
    _set_toml(cfg, V2_EXTRA + '\n[mode]\nstage = "report-only"\n')
    base2 = _snapshot(cfg, "base2.json")
    _drop_row(cfg)
    _refresh(cfg)
    capsys.readouterr()
    assert _check(cfg, base2) == 0
    assert "loosening without a change record" in capsys.readouterr().out


def test_tightening_and_neutral_changes_pass_and_are_listed(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)
    rows = _register(cfg)
    rows.append(v2_row(id="FIN-03"))
    _write_register(cfg, rows)
    cfg.write_text(cfg.read_text().replace('name = "Demo"', 'name = "Demo renamed"'))
    _refresh(cfg)
    capsys.readouterr()
    assert _check(cfg, base) == 0
    out = capsys.readouterr().out
    assert "[tightening] rows: row added: FIN-03" in out
    assert "[neutral] config" in out


def test_base_ref_reads_the_baseline_from_git_not_from_the_working_tree(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    root = cfg.parent
    assert rr(cfg, "baseline", "update") == 0

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
            cwd=root, check=True, capture_output=True,
        )

    git("init", "-q", "-b", "main")
    git("add", "riskrated.baseline.json")
    git("commit", "-q", "-m", "base")
    _drop_row(cfg)
    _refresh(cfg)
    capsys.readouterr()
    assert rr(cfg, "check", "baseline", "--base-ref", "HEAD") == 1
    assert "row removed" in capsys.readouterr().out
    assert rr(cfg, "check", "baseline", "--base-ref", "no-such-ref") == 2
    assert rr(cfg, "check", "baseline", "--base-ref", "--evil") == 2


def test_baseline_diff_classifies_without_failing(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    base = _snapshot(cfg)
    _drop_row(cfg)
    capsys.readouterr()
    assert rr(cfg, "baseline", "diff", "--base", str(base)) == 0
    assert "[loosening] rows: row removed: FIN-02" in capsys.readouterr().out


def test_baseline_file_is_deterministic_and_unsigned(make_v2: MakeV2) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    assert rr(cfg, "baseline", "update") == 0
    first = (cfg.parent / "riskrated.baseline.json").read_bytes()
    assert rr(cfg, "baseline", "update") == 0
    assert (cfg.parent / "riskrated.baseline.json").read_bytes() == first
    data = json.loads(first)
    assert data["approval"] == "unsigned" and data["schema_status"] == "provisional"
    for comp in data["components"].values():
        assert comp["sha256"] == sha256_of(comp["value"])


def test_every_changed_component_is_classified_never_silently_dropped() -> None:
    """Classifier unit check: a component that differs with no provable direction is a loosening."""
    def comp(value: object) -> dict[str, object]:
        return {"sha256": sha256_of(value), "value": value}

    names = ("bands", "config", "decision_lock", "gate", "layers", "mode", "profile", "ratchet",
             "register_source", "requirements", "rows", "run", "scoring")
    same = {n: comp({}) for n in names}
    assert diff_components(same, same) == []
    base = dict(same, run=comp({"record": "a"}))
    head = dict(same, run=comp({"record": "b"}))
    changes = diff_components(base, head)
    assert [c.direction for c in changes] == ["loosening"]
    assert isinstance(changes[0], Change)


def test_decision_lock_changes_are_classified(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    for mutate, needle in (
        (_weaken_criterion, "criterion: unique-cause -> masking"),
        (_drop_decision, "decision left the scope: d2"),
        (_drop_decision_link, "requirement link removed: d1"),
    ):
        cfg = make_v2(TWO_ROWS, TWO_REQS)
        write_lock(cfg, [lock_entry("d1", ["REQ-1"]), lock_entry("d2", ["REQ-1"])])
        base = _snapshot(cfg)
        mutate(cfg)
        _refresh(cfg)
        capsys.readouterr()
        assert _check(cfg, base) == 1
        assert needle in capsys.readouterr().out


def test_parse_rejects_unknown_schema_version(tmp_path: Path) -> None:
    from riskrated.errors import ConfigError

    bad = json.dumps({"schema_version": 2})
    with pytest.raises(ConfigError):
        parse_baseline(tmp_path / "b.json", bad.encode())


def _lock_component(**scan: list[str]) -> dict[str, Any]:
    value: dict[str, Any] = {"criterion": "masking", "decisions": {}}
    if scan:
        value["scan"] = {"include": [], "exclude": [], **scan}
    return {"sha256": sha256_of(value), "value": value}


@pytest.mark.parametrize(
    "base, head, direction, needle",
    [
        ({}, {"exclude": ["gen"]}, "loosening", "[scan] exclude entry added: gen"),
        ({"exclude": ["a"]}, {"exclude": ["a", "b"]}, "loosening", "exclude entry added: b"),
        ({}, {"include": ["src"]}, "loosening", "[scan] include list introduced"),
        (
            {"include": ["src", "lib"]},
            {"include": ["src"]},
            "loosening",
            "[scan] include entry removed: lib",
        ),
        ({"exclude": ["gen"]}, {}, "tightening", "[scan] exclude entry removed: gen"),
        ({"include": ["src"]}, {}, "tightening", "[scan] include list removed"),
        (
            {"include": ["src"]},
            {"include": ["src", "lib"]},
            "tightening",
            "[scan] include entry added: lib",
        ),
    ],
)
def test_a_scan_include_or_exclude_change_in_the_lock_is_classified(
    base: dict[str, list[str]], head: dict[str, list[str]], direction: str, needle: str
) -> None:
    names = ("bands", "config", "gate", "layers", "mode", "profile", "ratchet",
             "register_source", "requirements", "rows", "run", "scoring")
    rest = {n: {"sha256": sha256_of({}), "value": {}} for n in names}
    changes = diff_components(
        {**rest, "decision_lock": _lock_component(**base)},
        {**rest, "decision_lock": _lock_component(**head)},
    )
    assert [c.direction for c in changes if needle in c.line()] == [direction]


def test_adding_a_scan_exclude_to_the_lock_needs_a_change_record(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(TWO_ROWS, TWO_REQS)
    lock = write_lock(cfg, [lock_entry("d1", ["REQ-1"])])
    base = _snapshot(cfg)
    data = json.loads(lock.read_text())
    data["config"]["scan"] = {"include": [], "exclude": ["src/newpolicy.py"]}
    lock.write_text(json.dumps(data, sort_keys=True, indent=2))
    _refresh(cfg)
    capsys.readouterr()
    assert _check(cfg, base) == 1
    assert "[scan] exclude entry added: src/newpolicy.py" in capsys.readouterr().out
