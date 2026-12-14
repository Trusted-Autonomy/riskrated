"""The context brief and the shipped outcome profiles."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.draft.context import (
    CONTEXT_FILE,
    PROFILES_DIR,
    load_brief,
    load_profile,
    merge_outcomes,
    shipped_profiles,
    write_template,
)
from riskrated.draft.model import ContextBrief, DraftError, OutcomeClass


def _brief(tmp_path: Path, text: str) -> Path:
    path = tmp_path / CONTEXT_FILE
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_brief_is_empty(tmp_path: Path) -> None:
    brief = load_brief(tmp_path / CONTEXT_FILE)
    assert brief == ContextBrief() and brief.empty and brief.confirmed_by is None


def test_template_round_trips_as_an_unconfirmed_empty_brief(tmp_path: Path) -> None:
    path = tmp_path / CONTEXT_FILE
    write_template(path)
    text = path.read_text(encoding="utf-8")
    for key in ("purpose", "users", "assets", "regulated", "bad_day", "extra_outcomes"):
        assert f"{key}:" in text
    assert "confirmed_by" in text
    assert "\u2014" not in text and "\u2013" not in text
    brief = load_brief(path)
    assert brief.empty and brief.confirmed_by is None and brief.extra_outcomes == ()


def test_template_does_not_overwrite_without_force(tmp_path: Path) -> None:
    path = tmp_path / CONTEXT_FILE
    path.write_text("purpose: mine\n", encoding="utf-8")
    with pytest.raises(DraftError, match="already exists"):
        write_template(path)
    assert path.read_text(encoding="utf-8") == "purpose: mine\n"
    write_template(path, force=True)
    assert "bad_day" in path.read_text(encoding="utf-8")


def test_filled_brief_loads(tmp_path: Path) -> None:
    path = _brief(
        tmp_path,
        """\
purpose: Ships parcels.
users: Warehouse staff.
assets: Orders.
regulated: none known
bad_day: A parcel is sent twice.
extra_outcomes:
  - id: duplicate-shipment
    label: Duplicate shipment
    description: An order is sent twice.
    typical_impact_class: I2
  - id: other-harm
    label: Other
    description: Something else.
confirmed_by: Ada
""",
    )
    brief = load_brief(path)
    assert brief.purpose == "Ships parcels." and not brief.empty
    assert brief.confirmed_by == "Ada"
    assert [o.id for o in brief.extra_outcomes] == ["duplicate-shipment", "other-harm"]
    assert brief.extra_outcomes[0].typical_impact_class == "I2"
    assert brief.extra_outcomes[1].typical_impact_class is None


_OUTCOME = "  - id: {id}\n    label: L\n    description: D\n{extra}"


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("purpose: x\nsurprise: 1\n", "unknown key"),
        ("purpose: [a]\n", "must be a string"),
        ("purpose: 12\n", "must be a string"),
        ("- a\n- b\n", "mapping"),
        (f"purpose: {'x' * 2001}\n", "2000"),
        ("extra_outcomes: nope\n", "must be a list"),
        ("extra_outcomes:\n" + _OUTCOME.format(id="Bad_Id", extra=""), "must match"),
        ("extra_outcomes:\n" + _OUTCOME.format(id="a", extra=""), "must match"),
        ("extra_outcomes:\n" + _OUTCOME.format(id="1abc", extra=""), "must match"),
        ("extra_outcomes:\n" + _OUTCOME.format(id="a" * 41, extra=""), "must match"),
        (
            "extra_outcomes:\n"
            + _OUTCOME.format(id="ok-id", extra="    typical_impact_class: I5\n"),
            "typical_impact_class",
        ),
        (
            "extra_outcomes:\n" + _OUTCOME.format(id="ok-id", extra="    color: red\n"),
            "unknown key",
        ),
        ("extra_outcomes:\n  - just a string\n", "mapping"),
        ("extra_outcomes:\n  - id: ok-id\n    label: L\n", "description"),
        (
            "extra_outcomes:\n"
            + _OUTCOME.format(id="same-id", extra="")
            + _OUTCOME.format(id="same-id", extra=""),
            "twice",
        ),
        (
            "extra_outcomes:\n"
            + "".join(_OUTCOME.format(id=f"outcome-{i}", extra="") for i in range(13)),
            "at most 12",
        ),
        ("purpose: a\npurpose: b\n", "uplicate"),
    ],
)
def test_brief_rejections(tmp_path: Path, text: str, match: str) -> None:
    with pytest.raises(DraftError, match=match):
        load_brief(_brief(tmp_path, text))


def test_twelve_extra_outcomes_are_allowed(tmp_path: Path) -> None:
    text = "extra_outcomes:\n" + "".join(
        _OUTCOME.format(id=f"outcome-{i}", extra="") for i in range(12)
    )
    assert len(load_brief(_brief(tmp_path, text)).extra_outcomes) == 12


def test_shipped_profiles() -> None:
    assert shipped_profiles() == ["generic-software", "web-service"]
    gid, gstatus, generic = load_profile("generic-software")
    wid, wstatus, web = load_profile("web-service")
    assert (gid, wid) == ("generic-software", "web-service")
    assert gstatus == wstatus == "unaudited-estimate"
    assert len(generic) >= 8
    web_ids = {o.id for o in web}
    assert {o.id for o in generic} < web_ids
    assert {"cross-tenant-access", "account-takeover", "abuse-of-resources"} <= web_ids
    for outcome in (*generic, *web):
        assert outcome.typical_impact_class in ("I1", "I2", "I3", "I4")
        assert outcome.label and outcome.description.endswith(".")
    for name in shipped_profiles():
        raw = (PROFILES_DIR / f"{name}.yaml").read_text(encoding="utf-8")
        assert "not reviewed by a practitioner" in raw and "not audited" in raw
        assert "\u2014" not in raw and "\u2013" not in raw


def test_unknown_profile_names_the_shipped_ones() -> None:
    with pytest.raises(DraftError, match="generic-software"):
        load_profile("nope")
    with pytest.raises(DraftError):
        load_profile("../context")


def test_merge_appends_and_rejects_duplicates() -> None:
    base = (OutcomeClass("wrong-result", "W", "d", "I2"),)
    extra = (OutcomeClass("new-harm", "N", "d"),)
    assert [o.id for o in merge_outcomes(base, extra)] == ["wrong-result", "new-harm"]
    with pytest.raises(DraftError, match="wrong-result"):
        merge_outcomes(base, (OutcomeClass("wrong-result", "again", "d"),))
