"""`rr draft groom DRAFTS... --source PATH` and `rr draft groom eval`. See docs/groom.md.

    rr draft groom DRAFTS... --source PATH [--review FILE.tsv] [--bank FILE] [--url URL]
                   [--out DIR] [--limit N] [--dry-run] [--json]
    rr draft groom eval --groomed DIR --review FILE.tsv [--json]

Advisory only: nothing here edits a register or a draft, and no gate reads the output.
Exit codes: 0 done, 1 the server could not be reached for some candidates, 2 input or tool error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from riskrated.config import load_config

from . import domaincheck, groom, groom_eval, groom_report
from . import groom_features as gf
from .groom_bank import load_bank
from .model import DraftError

DEFAULT_OUT = ".riskrated/groom"


def _positive(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _fraction(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not 0.5 <= value <= 1.0:
        raise argparse.ArgumentTypeError("must be between 0.5 and 1.0")
    return value


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr draft groom",
        description="Check model-drafted risk candidates with plain code and a local Decider. "
                    "Advisory only: nothing is edited or deleted.",
    )
    p.add_argument("drafts", nargs="+", metavar="DRAFTS",
                   help="register-proposals.yaml files, run folders, or a folder of runs "
                        "(the latest run is used)")
    p.add_argument("--source", required=True, metavar="PATH",
                   help="the source tree the drafts cite (quote paths are relative to it)")
    p.add_argument("--review", metavar="FILE.tsv",
                   help="a reviewer's verdicts (id, verdict columns); added to groomed.tsv")
    p.add_argument("--bank", metavar="FILE",
                   help="question bank (default: the shipped one; format in docs/groom.md)")
    p.add_argument("--url", metavar="URL",
                   help="the local Decider, loopback plain http only (default: [review].url, "
                        "else http://127.0.0.1:8700)")
    p.add_argument("--out", metavar="DIR", default=DEFAULT_OUT,
                   help=f"where results and the checkpoint go (default: {DEFAULT_OUT})")
    p.add_argument("--limit", type=_positive, metavar="N", help="groom at most N candidates")
    p.add_argument("--only", metavar="ID[,ID]", help="groom only these candidate ids")
    p.add_argument("--only-reviewed", action="store_true",
                   help="groom only the ids that are in --review")
    p.add_argument("--dry-run", action="store_true",
                   help="show what would be asked; contact no server, write no file")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--min-confidence", type=_fraction, default=0.85, metavar="P",
                   help="a server answer counts as a signal only at this probability or more "
                        "(default 0.85)")
    p.add_argument("--context-lines", type=_positive, default=6, metavar="N",
                   help="lines of code shown around each cited line (default 6)")
    p.add_argument("--max-context-chars", type=_positive, default=4500, metavar="N",
                   help="cap on the text sent per request (default 4500; the server itself "
                        "cuts silently at 1536 tokens)")
    p.add_argument("--max-pairs", type=int, default=2, metavar="N",
                   help="duplicate questions per candidate (default 2)")
    p.add_argument("--timeout", type=float, metavar="SECONDS",
                   help="per request (default: [review].timeout_seconds, else 30)")
    p.add_argument("--label", metavar="TEXT", help="free text recorded as the model label")
    p.add_argument("--save-context", action="store_true",
                   help="keep the exact text sent for each request in groomed.json")
    p.add_argument("--fresh", action="store_true", help="ignore and replace an earlier checkpoint")
    p.add_argument("--config", metavar="FILE", help="riskrated.toml, for its [review] table")
    return p


def _eval_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr draft groom eval",
        description="Score a groom run against a reviewer's verdicts. No model.",
    )
    p.add_argument("--groomed", required=True, metavar="DIR", help="the folder groom wrote")
    p.add_argument("--review", required=True, metavar="FILE.tsv",
                   help="reviewer verdicts (id, verdict columns)")
    p.add_argument("--json", action="store_true", help="print the scores as JSON")
    return p


def _config(arg: str | None) -> Any:
    if arg is None:
        return None
    path = Path(arg)
    if not path.is_file():
        raise DraftError(f"config {path} not found")
    return load_config(path)


def _say(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def _eval(argv: Sequence[str]) -> int:
    args = _eval_parser().parse_args(argv)
    review = groom.read_review(Path(args.review))
    records = groom_eval.load_groomed(Path(args.groomed))
    result = groom_eval.evaluate(records, review)
    print(json.dumps(result, indent=2) if args.json else groom_eval.render(result), end="\n"
          if args.json else "")
    return 0


def main(argv: Sequence[str]) -> int:
    args_in = list(argv)
    if args_in and args_in[0] == "eval":
        return _eval(args_in[1:])
    args = _parser().parse_args(args_in)
    source = Path(args.source)
    if not source.is_dir():
        raise DraftError(f"--source {source} is not a folder")
    review = groom.read_review(Path(args.review)) if args.review else None
    if args.only_reviewed and review is None:
        raise DraftError("--only-reviewed needs --review")
    bank = load_bank(Path(args.bank) if args.bank else None)
    config = _config(args.config)
    cs = domaincheck.settings_from(
        config, url=args.url, timeout=args.timeout, label=args.label, form="choice")
    backend = domaincheck.make_backend(cs)  # refuses anything but loopback plain http
    settings = groom.GroomSettings(
        min_confidence=args.min_confidence, context_lines=args.context_lines,
        max_context_chars=args.max_context_chars, max_pairs=max(0, args.max_pairs),
        model_label=cs.model_label, save_context=args.save_context,
    )
    cands, notes = groom.load_candidates([Path(d) for d in args.drafts])
    only: set[str] | None = None
    if args.only:
        only = {x.strip() for x in args.only.split(",") if x.strip()}
    if args.only_reviewed:
        assert review is not None
        known = {c.id for c in cands}
        absent = sorted(set(review) - known)
        if absent:
            notes.append(f"{len(absent)} reviewed id(s) are not in the drafts and were not groomed")
        wanted = set(review) & known
        only = wanted if only is None else only & wanted
    selected = groom.select(cands, only=only, limit=args.limit)
    if not selected:
        raise DraftError("nothing to groom: no candidate matches the selection")
    tree = gf.SourceTree(source)

    if args.dry_run:
        plan = groom.dry_run(selected, cands, tree=tree, bank=bank, settings=settings)
        _print_dry(plan, len(cands), args.json)
        return 0

    out = Path(args.out)
    state = out / groom.STATE_NAME
    if args.fresh and state.is_file():
        state.unlink()
    result = groom.run(
        selected, cands, tree=tree, bank=bank, backend=backend, settings=settings, out=out,
        source=source, progress=None if args.json else groom.stderr_progress, notes=notes,
    )
    settings_doc = {
        "min_confidence": settings.min_confidence, "context_lines": settings.context_lines,
        "max_context_chars": settings.max_context_chars, "max_pairs": settings.max_pairs,
        "model_label": settings.model_label,
    }
    files = groom_report.write_outputs(
        out, result, bank=bank, settings=settings_doc, source=str(source), url=cs.url,
        review=review, total_candidates=len(cands),
    )
    if args.json:
        print((out / groom.GROOMED_JSON).read_text(encoding="utf-8"), end="")
    else:
        counts = groom_report.counts(result.records)
        print("groom: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
        if result.reused:
            print(f"  {result.reused} taken from the checkpoint")
        if result.aborted:
            print(f"  aborted: {result.aborted}")
        for f in files:
            print(f"  wrote {f}")
        print("  advisory only: nothing was edited or deleted")
    unavailable = any("server_unavailable" in r["flags"] for r in result.records)
    return 1 if unavailable else 0


def _print_dry(plan: list[dict[str, Any]], total: int, as_json: bool) -> None:
    n_req = sum(len(p["requests"]) for p in plan)
    n_q = sum(len(r["questions"]) for p in plan for r in p["requests"])
    if as_json:
        print(json.dumps({
            "dry_run": True, "candidates_in_drafts": total, "candidates": len(plan),
            "requests": n_req, "questions": n_q, "plan": plan,
        }, indent=2))
        return
    print(f"groom dry run: {len(plan)} of {total} candidates, {n_req} request(s), "
          f"{n_q} question(s); no server was contacted and no file was written")
    flags: dict[str, int] = {}
    for p in plan:
        for f in p["flags"] + p["problems"]:
            flags[f] = flags.get(f, 0) + 1
    for k, v in sorted(flags.items()):
        print(f"  {k}: {v}")
    sizes = sorted(r["context_chars"] for p in plan for r in p["requests"])
    if sizes:
        print(f"  context chars: median {sizes[len(sizes) // 2]}, max {sizes[-1]}")
