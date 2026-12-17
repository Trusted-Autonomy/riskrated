"""`rr review setup | tests | show | calibrate`: the advisory test-quality layer.

    rr review setup [--model ID] [--no-download]   # fetch a local model, start it, test it

    rr review tests [--config C] [--map PATH] [--rows ID,...] [--dry-run] [--refresh]
    rr review show [--config C] [--sidecar PATH]
    rr review calibrate --labels labels.yaml --results review.json [--out PATH [--record]]

Exit codes: 0 completed, 2 configuration, input or backend error. There is **no exit 1**: a poor
verdict never fails a build (docs/review.md, rule 1). Nothing here is read by any gate.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..bands import band_for_score
from ..config import Config, load_config
from ..errors import ConfigError, RiskratedError
from ..provisional import load_register_noticed
from . import sidecar as sc
from .backend import build_backend, close_backend
from .calibrate import calibrate, load_labels, render
from .facts import Unreviewable, locate_from_ref
from .questions import QUESTION_SET_VERSION, QUESTIONS
from .run import (
    PlannedTest,
    assemble,
    effective_min_score,
    execute,
    load_map,
    plan_tests,
    select_rows,
)
from .settings import (
    BUILTIN_SERVE,
    BUILTIN_STARTUP_TIMEOUT_SECONDS,
    DEFAULT_DECIDER_MODEL,
    ReviewSettings,
)
from .setup import run_setup

EXIT_OK = 0
EXIT_ERROR = 2

BANNER = (
    "ADVISORY, model-derived, not evidence. It cannot satisfy a requirement or close a gap, "
    "and no gate reads it. A model verdict is not a human assessment."
)
UNCALIBRATED = "confidence: UNCALIBRATED (the model's own number; not a probability)"
CRITICAL_NOTE = (
    "CRITICAL row: a model verdict is not an independent assessment. This row still needs a "
    "human independent assessor."
)
FIXTURE_BANNER = (
    "FIXTURE BACKEND: the answers are canned and say nothing about these tests. This output "
    "shows the format only."
)
CALIBRATION_NOTE = "calibration sample: not a probability for tests outside that sample"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr review",
        description="Advisory review of whether cited tests check what they claim.",
    )
    sub = p.add_subparsers(dest="action", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--config", default="riskrated.toml", help="path to riskrated.toml")
        sp.add_argument("--root", default=None, help="project root (default: the config's dir)")

    st = sub.add_parser(
        "setup",
        help="download a local model, start the built-in server, ask it two test questions "
        "(needs: pip install 'riskrated[decider]')",
    )
    st.add_argument("--model", default=DEFAULT_DECIDER_MODEL,
                    help="Hugging Face model id or an absolute directory "
                         f"(default {DEFAULT_DECIDER_MODEL})")
    st.add_argument("--no-download", action="store_true",
                    help="never download: use a model that is already on this machine")
    st.add_argument("--startup-timeout", type=float, default=BUILTIN_STARTUP_TIMEOUT_SECONDS,
                    help="seconds to wait for the server to load the model")

    t = sub.add_parser("tests", help="Tier 1 facts, then Tier 2 questions; writes the sidecar")
    common(t)
    t.add_argument("--map", default=None, help="an `rr map` test-mapping.json (adds a Tier 1 fact)")
    t.add_argument("--rows", default=None, help="comma-separated row ids (default: by min score)")
    t.add_argument("--dry-run", action="store_true",
                   help="print exactly what would be sent and send nothing; writes no sidecar")
    t.add_argument("--refresh", action="store_true", help="ask again even if a stored answer fits")

    s = sub.add_parser("show", help="print the sidecar, always starting with the advisory banner")
    common(s)
    s.add_argument("--sidecar", default=None, help="sidecar to show (default: [review].sidecar)")

    c = sub.add_parser("calibrate", help="compare model verdicts to a human-labelled sample")
    c.add_argument("--labels", required=True, help="labels.yaml")
    c.add_argument("--results", required=True, help="the sidecar `rr review tests` wrote")
    c.add_argument("--out", default=None, help="write the calibration report here (JSON)")
    c.add_argument("--record", action="store_true",
                   help="with --out: reference the report from the sidecar "
                        "(so `show` says calibrated)")
    return p


def _load(
    args: argparse.Namespace, *, need_settings: bool = True
) -> tuple[Config, ReviewSettings | None]:
    config = load_config(Path(args.config), Path(args.root) if args.root else None)
    if config.review is None and need_settings:
        raise ConfigError(
            "riskrated.toml has no [review] table, so `rr review` is off. To enable it add, for "
            'example: [review] backend = "fixture" (canned answers, to see the format) or '
            'backend = "decider" with url = "http://127.0.0.1:8700" (a local Decider server). '
            "See docs/review.md"
        )
    return config, config.review


def _backend_lines(settings: ReviewSettings) -> list[str]:
    where = "" if settings.backend == "fixture" else f" at {settings.url}"
    lines = [f"backend: {settings.backend}{where}; model label {settings.model_label!r}"]
    if settings.serve_script == BUILTIN_SERVE:
        lines.append(
            "rr starts the Decider server of the decider-ai package on that port and stops it "
            "when done"
        )
    elif settings.serve_script is not None:
        lines.append(
            f"rr starts {settings.serve_script} (port of the url above) and stops it when done"
        )
    if settings.backend == "fixture":
        lines.append(FIXTURE_BANNER)
    return lines


def _cmd_tests(args: argparse.Namespace) -> int:
    config, settings = _load(args)
    assert settings is not None
    register = load_register_noticed(config.resolve(config.register_path), config.register_format)
    map_doc = load_map(Path(args.map)) if args.map else None
    only = [r.strip() for r in args.rows.split(",") if r.strip()] if args.rows else None
    min_score = effective_min_score(config, settings)
    rows = select_rows(register, min_score, only)
    planned = plan_tests(config, rows, settings, map_doc)
    scope = f"rows {','.join(only)}" if only else f"rows with score >= {min_score}"
    print(f"rr review tests: {config.project_name}")
    print(f"  {BANNER}")
    for line in _backend_lines(settings):
        print(f"  {line}")
    print(f"  question set version {QUESTION_SET_VERSION}; {scope}: {len(rows)} row(s), "
          f"{len(planned)} cited test(s)")
    if args.dry_run:
        _print_dry_run(planned, settings)
        return EXIT_OK

    sidecar_path = config.resolve(settings.sidecar)
    old = sc.load_sidecar(sidecar_path, missing_ok=True)
    backend = build_backend(
        settings.backend, settings.url, settings.timeout_seconds, settings.model_label,
        serve_script=settings.serve_script,
        startup_timeout_seconds=settings.startup_timeout_seconds,
    )
    try:
        result = execute(planned, backend, settings, old, refresh=args.refresh, say=print)
    finally:
        close_backend(backend)
    doc = assemble(config, register, rows, planned, result, settings, old)
    sc.save_sidecar(sidecar_path, doc)
    counts: dict[str, int] = {}
    for entry in result.entries.values():
        counts[entry["status"]] = counts.get(entry["status"], 0) + 1
    summary = ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) or "nothing attempted"
    print(f"  {summary}; {len(result.reused)} stored answer(s) reused (--refresh asks again)")
    print(f"  sidecar: {sidecar_path}")
    print(f"  {UNCALIBRATED if not doc['calibration'] else CALIBRATION_NOTE}")
    if result.aborted is not None:
        print(f"rr review tests: backend failure: {result.aborted}", file=sys.stderr)
        print("rr review tests: stopped early; answers obtained so far were saved", file=sys.stderr)
        return EXIT_ERROR
    print("rr review tests: done (advisory; exit 0 whatever the verdicts)")
    return EXIT_OK


def _print_dry_run(planned: list[PlannedTest], settings: ReviewSettings) -> None:
    print("  DRY RUN: nothing is sent and no sidecar is written")
    for p in planned:
        print(f"\n  row {p.row.id} / {p.test_id}")
        if p.reason is not None:
            print(f"    unreviewable: {p.reason}")
            continue
        assert p.context is not None and p.located is not None
        text = p.context.text
        print(f"    would send to: {settings.backend}"
              + ("" if settings.backend == "fixture" else f" {settings.url}"))
        print(f"    context: {len(text)} chars, {len(text.encode('utf-8'))} bytes, "
              f"truncated: {'yes' if p.context.truncated else 'no'} "
              f"(limit {settings.max_context_chars}; test source "
              f"{p.context.test_chars_shown} of {p.context.test_chars_total} chars)")
        if p.secret_rules:
            print(f"    WITHHELD: possible secret ({', '.join(p.secret_rules)}); "
                  f"nothing would be sent")
            continue
        for q in QUESTIONS:
            options = f" options {list(q.schema.options)}" if q.schema.options else ""
            print(f"    question {q.id} [{q.schema.kind}]{options}: {q.text}")
        print("    --- context (identical for all three questions) ---")
        for line in text.splitlines():
            print(f"    | {line}")
        print("    --- end context ---")


def _calibration_status(doc: dict[str, Any], sidecar_path: Path) -> list[str]:
    ref = doc.get("calibration")
    if not ref:
        return [UNCALIBRATED]
    target = (sidecar_path.parent / ref["file"])
    if not target.is_file() or sc.file_sha256(target) != ref.get("sha256"):
        return [UNCALIBRATED + f" (the referenced calibration file {ref['file']!r} is missing "
                f"or changed)"]
    return [
        f"confidence: model's own number, checked against {ref['sample_size']} human-labelled "
        f"test(s): accuracy {ref['accuracy']:.1%} (see {ref['file']}); {CALIBRATION_NOTE}"
    ]


def _fmt_answer(value: object) -> str:
    return ("yes" if value else "no") if isinstance(value, bool) else str(value)


def _fmt_ref(value: bool | None) -> str:
    return "n/a (no implementation[] entry)" if value is None else ("yes" if value else "no")


def _show_entry(
    entry: dict[str, Any], config: Config | None, out: list[str]
) -> None:
    out.append(f"  test {entry['test_id']}  [{entry['status']}]")
    if entry["status"] in ("unreviewable", "withheld"):
        out.append(f"    {entry.get('reason', '(no reason recorded)')}")
        if entry["status"] == "unreviewable":
            return
    if entry.get("source_path"):
        stale = ""
        if config is not None:
            now = locate_from_ref(config.root, entry["source_path"], entry["symbol"])
            if isinstance(now, Unreviewable):
                stale = f"  STALE: {now.reason}"
            elif now.digest != entry["source_digest"]:
                stale = "  STALE: the test changed since it was reviewed; run `rr review tests`"
        out.append(f"    source: {entry['source_path']}::{entry['symbol']} "
                   f"sha256 {entry['source_digest'][:12]}{stale}")
    facts = entry.get("facts")
    if facts:
        out.append(
            f"    tier 1 (deterministic): {facts['assertion_count']} assertion(s) "
            f"(assert {facts['assert_statements']}, raises/warns {facts['raises_blocks']}, "
            f"unittest {facts['unittest_assertions']}; {facts['trivial_assertions']} trivially "
            f"true); no assertion at all: {'YES' if facts['has_no_assertion'] else 'no'}"
        )
        out.append(
            f"      names implementation file: {_fmt_ref(facts['references_implementation_file'])}"
            f"; names implementation symbol: {_fmt_ref(facts['references_implementation_symbol'])}"
            f" (name-level only: not evidence the code runs or is checked)"
        )
        m = facts["map"]
        if m["checked"]:
            out.append(f"      rr map says: {m.get('verdict') or 'no verdict for this citation'}"
                       f" (reaches implementation: {m['reaches_implementation']})")
    if entry.get("truncated"):
        out.append("    context was TRUNCATED (the model saw only part of the test)")
    questions = entry.get("questions") or []
    if questions:
        out.append("    tier 2 (advisory, model answers):")
        for q in questions:
            out.append(f"      {q['question_id']}: {_fmt_answer(q['answer'])} "
                       f"(confidence {q['confidence']:.2f}, model {q['model_id']}, "
                       f"{q['latency_ms']} ms)")
    if entry["status"] == "error":
        out.append(f"    {entry.get('reason', '(no reason recorded)')}")
    if entry["status"] == "reviewed":
        out.append(f"    verdict (advisory): {entry['verdict']}, confidence "
                   f"{entry['verdict_confidence']:.2f} (the lowest of the three)")
        if facts and facts["has_no_assertion"] and any(
            q["question_id"] == "assertion_strength" and q["answer"] == "asserts_outcome"
            for q in questions
        ):
            out.append("    note: the model says the test asserts an outcome, but Tier 1 found no "
                       "assertion in the test body (a helper may assert; check by hand)")


def _cmd_show(args: argparse.Namespace) -> int:
    config: Config | None = None
    settings: ReviewSettings | None = None
    if Path(args.config).is_file():
        config, settings = _load(args, need_settings=args.sidecar is not None)
    elif args.sidecar is None:
        raise ConfigError(f"config not found: {args.config}; pass --config or --sidecar PATH")
    if args.sidecar:
        sidecar_path = Path(args.sidecar)
    else:
        assert config is not None and settings is not None
        sidecar_path = config.resolve(settings.sidecar)
    doc = sc.load_sidecar(sidecar_path)
    assert doc is not None
    out = [BANNER, *_calibration_status(doc, sidecar_path)]
    backend = doc.get("backend", {})
    out.append(f"backend {backend.get('kind')}; model label {backend.get('model_label')!r}; "
               f"question set version {doc.get('question_set_version')}; tool "
               f"{doc.get('tool_version')}; generated {doc.get('meta', {}).get('generated_at')}")
    if backend.get("kind") == "fixture":
        out.append(FIXTURE_BANNER)
    if config is None:
        out.append("staleness not checked (no riskrated.toml to find the test files)")
    last_row = None
    for row_id, _test_id, entry in sc.iter_entries(doc):
        if row_id != last_row:
            info = doc["rows"][row_id]
            band = info.get("band") or band_for_score(info["score"])
            out.append("")
            out.append(f"row {row_id} (score {info['score']}, {band})")
            if band == "CRITICAL":
                out.append(f"  {CRITICAL_NOTE}")
            last_row = row_id
        _show_entry(entry, config, out)
    if last_row is None:
        out.append("(the sidecar holds no reviewed rows)")
    print("\n".join(out))
    return EXIT_OK


def _cmd_calibrate(args: argparse.Namespace) -> int:
    if args.record and not args.out:
        raise ConfigError("--record needs --out PATH (the file the sidecar will reference)")
    results = Path(args.results)
    doc = sc.load_sidecar(results)
    assert doc is not None
    cal = calibrate(load_labels(Path(args.labels)), doc)
    print(BANNER)
    print(f"calibration of {results.name} against {Path(args.labels).name} "
          f"(question set version {cal.question_set_version}; model label(s) "
          f"{cal.model_labels})")
    print("\n".join(render(cal)))
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            sc.dumps({"schema": "rr-review-calibration", "schema_version": 1,
                      "labels_file": Path(args.labels).name, **cal.as_dict()}),
            encoding="utf-8",
        )
        print(f"wrote {out}")
        if args.record:
            doc["calibration"] = {
                "file": os.path.relpath(out.resolve(), results.resolve().parent),
                "sha256": sc.file_sha256(out), "sample_size": cal.sample_size,
                "accuracy": cal.accuracy, "question_set_version": cal.question_set_version,
                "model_label": doc.get("backend", {}).get("model_label", ""),
            }
            sc.save_sidecar(results, doc)
            print(f"recorded the calibration in {results}")
    return EXIT_OK


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    try:
        if args.action == "setup":
            return run_setup(
                args.model,
                startup_timeout_seconds=args.startup_timeout,
                download=not args.no_download,
            )
        if args.action == "tests":
            return _cmd_tests(args)
        if args.action == "show":
            return _cmd_show(args)
        return _cmd_calibrate(args)
    except RiskratedError as exc:
        print(f"rr review {args.action}: {exc}", file=sys.stderr)
        return EXIT_ERROR

