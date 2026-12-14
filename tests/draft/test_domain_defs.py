"""Domain definitions: the shipped text, `riskrated.toml` definitions, the precedence between the
sources, per-domain provenance, and `rr draft domains`. No model call anywhere."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from riskrated.config import load_config
from riskrated.domain_settings import DraftSettings, parse_domains_table, parse_draft_settings
from riskrated.draft.cli import main as draft_main
from riskrated.draft.context import CONTEXT_FILE
from riskrated.draft.domains import resolve_vocabulary
from riskrated.draft.facts import build_facts
from riskrated.draft.model import (
    DEFAULT_DOMAINS,
    DOMAIN_SOURCES,
    Domain,
    DraftError,
    ExistingRow,
    parse_batch,
)
from riskrated.draft.prompts import SYSTEM
from riskrated.errors import ConfigError

from ..conftest import MakeProject, good_row
from .test_cli_flow import BILLING, GOOD
from .test_domains import _doc, _run

DEFAULTS = dict(DEFAULT_DOMAINS)


def row(rid: str, domain: str | None) -> ExistingRow:
    return ExistingRow(id=rid, description="d", domain=domain)


def settings(
    definitions: dict[str, str] | None = None, only: tuple[str, ...] = ()
) -> DraftSettings:
    return DraftSettings(definitions=definitions or {}, only=only)


def by_id(vocab: Any) -> dict[str, Any]:
    return {d.id: d for d in vocab.domains}


# --- the shipped definitions ---------------------------------------------------------------


def test_every_shipped_domain_is_defined_in_plain_words() -> None:
    assert [c for c, _ in DEFAULT_DOMAINS] == [
        "FIN", "SEC", "AUD", "OPS", "PROC", "AVAIL", "COMP", "ENV"]
    for code, text in DEFAULT_DOMAINS:
        assert "Boundary rule:" in text, code  # each says how to split it from its neighbour
        assert "\n" not in text and len(text) <= 600, code
    assert DOMAIN_SOURCES == ("brief", "config", "register", "default")


def test_the_system_prompt_tells_the_model_to_use_the_definitions() -> None:
    assert "definition" in SYSTEM and "boundary rule" in SYSTEM


# --- precedence: brief > config > register > default ---------------------------------------


def test_default_is_used_when_nothing_else_speaks() -> None:
    vocab, notes = resolve_vocabulary([])
    assert vocab.source == "default" and notes == []
    assert {d.source for d in vocab.domains} == {"default"}


def test_a_register_beats_the_defaults() -> None:
    vocab, _ = resolve_vocabulary([row("SEC-1", "SEC")])
    assert vocab.ids() == ("SEC",) and by_id(vocab)["SEC"].source == "register"
    assert by_id(vocab)["SEC"].definition == DEFAULTS["SEC"]  # a known code keeps its shipped text


def test_config_beats_the_register_and_the_default() -> None:
    cfg = settings({"SEC": "My own SEC text.", "FIN": "My own FIN text."})
    vocab, _ = resolve_vocabulary([row("SEC-1", "SEC")], draft=cfg)
    assert by_id(vocab)["SEC"].definition == "My own SEC text."
    assert by_id(vocab)["SEC"].source == "config"
    assert vocab.source == "register"  # the set is still the register's, plus the config's FIN
    assert vocab.ids() == ("SEC", "FIN") and by_id(vocab)["FIN"].source == "config"
    none, _ = resolve_vocabulary([], draft=cfg)
    assert none.source == "default"
    assert by_id(none)["FIN"].definition == "My own FIN text."
    assert by_id(none)["FIN"].source == "config" and by_id(none)["OPS"].source == "default"


def test_the_brief_beats_config_and_says_so() -> None:
    brief = (Domain("SEC", "Brief text.", source="brief"),)
    vocab, notes = resolve_vocabulary(
        [row("SEC-1", "SEC")], brief, draft=settings({"SEC": "Config text."}))
    assert vocab.source == "brief" and vocab.ids() == ("SEC",)
    assert by_id(vocab)["SEC"].definition == "Brief text."
    assert by_id(vocab)["SEC"].source == "brief"
    assert any("brief wins" in n for n in notes)


def test_a_plain_label_describes_a_register_domain_but_never_adds_one() -> None:
    vocab, _ = resolve_vocabulary([row("AVL-1", "AVL")], labels={"AVL": "Uptime", "ZZZ": "Nope"})
    assert vocab.ids() == ("AVL",) and by_id(vocab)["AVL"].source == "register"
    plain_default, _ = resolve_vocabulary([], labels={"ZZZ": "Nope"})
    assert "ZZZ" not in plain_default.ids()


# --- a domain a project adds ---------------------------------------------------------------


def test_a_user_added_domain_joins_the_set_with_source_config() -> None:
    vocab, notes = resolve_vocabulary(
        [], draft=settings({"PRIV": "Personal data handling inside our own code."}))
    assert vocab.ids() == (*DEFAULTS, "PRIV")
    assert by_id(vocab)["PRIV"].source == "config"
    assert any("adds the domain(s) PRIV" in n for n in notes)


def test_a_domain_added_by_config_must_be_a_usable_id_prefix() -> None:
    with pytest.raises(DraftError, match="not an id prefix"):
        resolve_vocabulary([], draft=settings({"priv": "lower case"}))


def test_too_many_domains_is_an_error() -> None:
    many = {f"D{i:02d}": "text." for i in range(9)}
    with pytest.raises(DraftError, match="at most 16"):
        resolve_vocabulary([], draft=settings(many))


# --- [draft].domains restricts the set ----------------------------------------------------


def test_draft_domains_is_the_whole_allowed_set_in_that_order() -> None:
    cfg = settings({"PRIV": "Personal data."}, only=("PRIV", "SEC", "FIN"))
    vocab, notes = resolve_vocabulary([], draft=cfg)
    assert vocab.ids() == ("PRIV", "SEC", "FIN") and vocab.source == "config"
    assert [d.source for d in vocab.domains] == ["config", "default", "default"]
    assert any("[draft].domains" in n for n in notes)


def test_draft_domains_leaves_register_domains_out_with_a_note() -> None:
    cfg = settings(only=("FIN",))
    vocab, notes = resolve_vocabulary([row("SEC-1", "SEC"), row("FIN-1", "FIN")], draft=cfg)
    assert vocab.ids() == ("FIN",) and by_id(vocab)["FIN"].source == "register"
    assert any("leaves out register domain(s) SEC" in n for n in notes)


def test_a_listed_code_with_no_definition_anywhere_is_an_error() -> None:
    with pytest.raises(DraftError, match=r"\[draft\]\.domains lists 'WHAT'.*no definition"):
        resolve_vocabulary([], draft=settings(only=("FIN", "WHAT")))


# --- strict config parsing ------------------------------------------------------------------


def test_config_parses_labels_definitions_and_the_draft_table(make_project: MakeProject) -> None:
    extra = (
        '\n[domains]\nAVL = "Availability"\n'
        '[domains.PRIV]\ndefinition = "Personal data."\nlabel = "Privacy"\n'
        '[draft]\ndomains = ["FIN", "PRIV"]\n'
    )
    config = load_config(make_project(extra=extra))
    assert config.domains == {"AVL": "Availability", "PRIV": "Privacy"}  # reports see labels only
    assert dict(config.draft.definitions) == {"PRIV": "Personal data."}
    assert config.draft.only == ("FIN", "PRIV")
    assert load_config(make_project()).draft == DraftSettings()


@pytest.mark.parametrize(
    ("extra", "needle"),
    [
        ('\n[domains.PRIV]\ndefinition = "x"\ncolour = "red"\n', "colour"),
        ("\n[domains.PRIV]\n", "needs `definition`"),
        ("\n[domains.PRIV]\ndefinition = 3\n", "non-empty string"),
        ('\n[domains.PRIV]\ndefinition = "  "\n', "non-empty string"),
        ('\n[domains.PRIV]\ndefinition = "' + "x" * 601 + '"\n', "one line of at most 600"),
        ('\n[domains.PRIV]\ndefinition = """a\nb"""\n', "one line"),
        ("\n[domains.PRIV]\nlabel = 3\n", "label must be a string"),
        ("\n[domains]\nPRIV = 3\n", "label string or a table"),
        ('\n[domains.1BAD]\ndefinition = "x"\n', "not a domain code"),
        ("\n[draft]\ncolour = 1\n", "colour"),
        ("\n[draft]\ndomains = []\n", "non-empty list"),
        ('\n[draft]\ndomains = "FIN"\n', "non-empty list"),
        ('\n[draft]\ndomains = ["FIN", "FIN"]\n', "twice"),
        ("\n[draft]\ndomains = [3]\n", "not a domain code"),
        ('\n[draft]\ndomains = ["FIN"]\n[domains.PRIV]\ndefinition = "x"\n', "leaves out"),
    ],
)
def test_a_bad_domain_or_draft_table_is_refused_by_name(
    make_project: MakeProject, extra: str, needle: str
) -> None:
    with pytest.raises(ConfigError, match=needle):
        load_config(make_project(extra=extra))


def test_parse_helpers_agree_with_the_loader() -> None:
    raw = {"domains": {"AVL": "Up", "PRIV": {"definition": "Personal data."}}}
    labels, defs = parse_domains_table(raw)
    assert labels == {"AVL": "Up"} and defs == {"PRIV": "Personal data."}
    assert parse_draft_settings({}, defs).only == ()


# --- end to end: provenance in the files, the prompt, the closed set -------------------------

CONFIG = (
    '\n[domains.PRIV]\ndefinition = "Personal data kept in our own code."\n'
    '[domains.FIN]\ndefinition = "Our money rules, including free-trial limits."\n'
)


def _project(make_project: MakeProject, extra: str = CONFIG) -> Path:
    cfg = make_project([good_row(id="FIN-01")], extra=extra)
    (cfg.parent / "app" / "billing.py").write_text(BILLING, encoding="utf-8")
    return cfg.parent


def test_the_proposals_file_records_where_each_definition_came_from(
    make_project: MakeProject,
) -> None:
    root = _project(make_project)
    assert _run(root, [{**GOOD, "domain": "PRIV", "domain_reason": "personal data"}]) == 0
    doc = _doc(root)
    sources = {d["id"]: d["source"] for d in doc["domains"]["domains"]}
    assert sources == {"FIN": "config", "PRIV": "config"}  # the register's FIN is re-described
    texts = {d["id"]: d["definition"] for d in doc["domains"]["domains"]}
    assert texts["PRIV"] == "Personal data kept in our own code."
    [p] = doc["proposals"]
    assert p["domain"] == "PRIV" and p["domain_source"] == "config"
    assert p["suggested_id"] == "PRIV-01"


def test_register_source_is_recorded_when_config_says_nothing(make_project: MakeProject) -> None:
    root = _project(make_project, extra="")
    assert _run(root, [GOOD]) == 0
    doc = _doc(root)
    assert doc["domains"]["source"] == "register"
    assert [d["source"] for d in doc["domains"]["domains"]] == ["register"]
    assert doc["proposals"][0]["domain_source"] == "register"


def test_a_brief_domain_is_recorded_as_brief(make_project: MakeProject) -> None:
    root = _project(make_project)
    (root / CONTEXT_FILE).write_text(
        "domains:\n  - {id: BIZ, definition: Business rules.}\n", encoding="utf-8")
    assert _run(root, [{**GOOD, "domain": "BIZ", "domain_reason": "pricing"}]) == 0
    doc = _doc(root)
    assert [d["source"] for d in doc["domains"]["domains"]] == ["brief"]
    assert doc["proposals"][0]["domain_source"] == "brief"
    facts = build_facts(root, config=load_config(root / "riskrated.toml"))
    assert any("brief wins" in n for n in facts.notes)


def test_the_prompt_shows_each_definition(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    facts_path = root / "facts.json"
    assert draft_main(["facts", str(root), "--out", str(facts_path)]) == 0
    capsys.readouterr()
    assert draft_main(["prompt", "--facts", str(facts_path), "--root", str(root),
                       "--component", "app"]) == 0
    user = json.loads(capsys.readouterr().out)["messages"][1]["content"]
    assert "- PRIV: Personal data kept in our own code." in user
    assert "- FIN: Our money rules, including free-trial limits." in user


def test_the_model_cannot_pick_a_domain_outside_the_closed_set(
    make_project: MakeProject,
) -> None:
    root = _project(make_project, extra=CONFIG + '[draft]\ndomains = ["FIN", "PRIV"]\n')
    assert _run(root, [{**GOOD, "domain": "SEC"}]) == 0  # SEC ships by default, but not here
    doc = _doc(root)
    assert doc["proposals"] == []
    assert "domain 'SEC' is not in the domain vocabulary" in " ".join(doc["rejected"][0]["reasons"])
    assert doc["domains"]["source"] == "config"
    assert [d["id"] for d in doc["domains"]["domains"]] == ["FIN", "PRIV"]


def test_a_model_written_id_is_still_refused() -> None:
    with pytest.raises(DraftError, match="unknown key.*id"):
        parse_batch({"drafts": [{**GOOD, "id": "PRIV-99"}]})


def test_the_facts_hash_changes_when_a_definition_changes(make_project: MakeProject) -> None:
    root = _project(make_project)
    first = build_facts(root, config=load_config(root / "riskrated.toml"))
    (root / "riskrated.toml").write_text(
        (root / "riskrated.toml").read_text().replace("Our money rules", "Different rules"))
    second = build_facts(root, config=load_config(root / "riskrated.toml"))
    assert first.sha256 != second.sha256


# --- rr draft domains ------------------------------------------------------------------------


def test_rr_draft_domains_prints_the_effective_set_without_a_model(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["domains", str(root)]) == 0
    out = capsys.readouterr().out
    assert "the set comes from: register" in out and "Nothing was sent to a model" in out
    assert re.search(r"^FIN +\[config\] +Our money rules, including free-trial limits\.$",
                     out, re.M)
    assert re.search(r"^PRIV +\[config\] +Personal data kept in our own code\.$", out, re.M)
    assert "riskrated.toml adds the domain(s) PRIV" in out
    assert "config = riskrated.toml" in out


def test_rr_draft_domains_shows_the_shipped_eight_with_no_register(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert draft_main(["domains", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    for code, text in DEFAULT_DOMAINS:
        assert re.search(rf"^{code} +\[default\] +{re.escape(text)}$", out, re.M), code
    assert "the set comes from: default" in out


def test_rr_draft_domains_json(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    assert draft_main(["domains", str(root), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["domains"]["source"] == "register"
    assert {d["id"]: d["source"] for d in data["domains"]["domains"]} == {
        "FIN": "config", "PRIV": "config"}
    assert isinstance(data["notes"], list)


def test_rr_draft_domains_follows_a_brief(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _project(make_project)
    (root / CONTEXT_FILE).write_text(
        "domains:\n  - {id: BIZ, definition: Business rules.}\n", encoding="utf-8")
    assert draft_main(["domains", str(root)]) == 0
    out = capsys.readouterr().out
    assert "the set comes from: brief" in out
    assert re.search(r"^BIZ +\[brief\] +Business rules\.$", out, re.M)
