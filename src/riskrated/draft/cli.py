"""`rr draft ...`: catalogue risks with a model, as proposals a person reviews.

    rr draft languages [PATH]                      what is in the tree and how well it is understood
    rr draft context init|check                    the context brief a person fills in
    rr draft domains [PATH] [--json]               the domains and definitions in effect (no model)
    rr draft facts [PATH] --out FILE               the deterministic fact pack
    rr draft plan [PATH] [--all] [--json FILE]     what a run would read and cost (no model)
    rr draft prompt --facts FILE --component NAME  the exact request, for an agent to answer itself
    rr draft run [PATH] ...                        ask a configured model (default deny; --dry-run)
    rr draft validate|import RESPONSE --facts FILE check or record an answer produced elsewhere
    rr draft domain-check [DIR|FILE] ...           ask a local TypedAsk Decider about each domain
    rr draft show [DIR|FILE] [--reveal]            read drafts (coverage, then those to resolve)
    rr draft list [DIR|FILE] [--needs-human]       one line per draft, or the ids needing a person
    rr draft resolve DRAFT_ID --domain CODE ...    a person settles a draft's domain
    rr draft apply [DRAFTS] [--only ID,...] [--dry-run]
                                                   write drafts into the register, provisional
    rr draft eval ...                              score drafts against a hand-written register
    rr draft groom DRAFTS... --source PATH         check drafted candidates, advise keep/demote
    rr draft groom eval --groomed DIR --review F   score a groom run against reviewer verdicts

Only `apply` edits the register, and only by adding rows marked `status: provisional`, which no
gate counts until a person promotes them. No gate reads what the other commands write.
Exit codes: 0 done, 1 some request failed or a check found something, 2 config or tool error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from riskrated.config import load_config
from riskrated.draft_limits import DraftLimits
from riskrated.errors import RiskratedError
from riskrated.llm.audit import AuditLog
from riskrated.llm.egress import path_allowed
from riskrated.llm.providers import build_provider
from riskrated.llm.settings import PROVIDERS, LlmSettings
from riskrated.skipdirs import FolderPolicy
from riskrated.standards.yamlio import load_strict_yaml

from . import apply, domaincheck, evaluate, languages, proposals, resolution, signals
from . import context as ctx
from .drafter import DraftOutcome, RiskDrafter
from .facts import build_facts, load_project_brief, project_domains
from .ledger import render_coverage
from .model import (
    DraftError,
    EnrichRequest,
    Facts,
    parse_batch,
    plain,
)
from .planreport import plan_json, render_plan, request_lines, run_command
from .prompts import BuiltRequest, build_identify
from .runner import (
    STATUS_COMPLETE,
    DraftRun,
    enrich_jobs,
    identify_jobs,
    resume_dir,
    temporary_warnings,
)
from .runplan import (
    DEFAULT_MAX_CHUNKS,
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MAX_TOTAL_CHARS,
    ResolvedLimits,
    identify_requests,
    plan_run,
    resolve_limits,
    segment_paths,
)
from .validate import validate_batch

DEFAULT_OUT = ".riskrated/drafts"


def _p(prog: str) -> argparse.ArgumentParser:
    return argparse.ArgumentParser(prog=f"rr draft {prog}", description=__doc__.split("\n")[0])


def _common(p: argparse.ArgumentParser, *, path: bool = True) -> None:
    if path:
        p.add_argument("path", nargs="?", default=".", help="project root (default: .)")
    p.add_argument("--config", help="riskrated.toml (optional; default: <root>/riskrated.toml)")


def _facts_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--standard", action="append", default=[], metavar="PACK",
                   help="shipped standard pack or pack dir to cite clauses from (repeatable)")
    p.add_argument("--profile", default="generic-software", help="outcome catalogue profile")
    p.add_argument("--brief", help="context brief file (default: <root>/riskrated.context.yaml)")
    p.add_argument("--register", help="existing register to avoid duplicating (optional)")


def _check_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--typedask-url", metavar="URL",
                   help="the local Decider server, loopback plain http only "
                        "(default: [review].url, else http://127.0.0.1:8700)")
    p.add_argument("--typedask-timeout", type=float, metavar="SECONDS",
                   help="per question (default: [review].timeout_seconds, else 30)")
    p.add_argument("--typedask-label", metavar="TEXT",
                   help="free text recorded as the backend's model label (default: [review])")


def _check_settings(args: argparse.Namespace, config: Any, form: str) -> domaincheck.CheckSettings:
    return domaincheck.settings_from(
        config, url=args.typedask_url, timeout=args.typedask_timeout,
        label=args.typedask_label, form=form)


def _load_config(root: Path, arg: str | None) -> Any:
    path = Path(arg) if arg else root / "riskrated.toml"
    if arg and not path.is_file():
        raise DraftError(f"config {path} not found")
    return load_config(path) if path.is_file() else None


def _facts(root: Path, args: argparse.Namespace, config: Any) -> Facts:
    return build_facts(
        root, config=config, register_path=Path(args.register) if args.register else None,
        standards=tuple(args.standard), profile=args.profile,
        brief_path=Path(args.brief) if args.brief else None,
    )


def _read_facts(path: str) -> Facts:
    try:
        return Facts.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise DraftError(f"cannot read facts {path}: {exc}") from exc


def _settings(args: argparse.Namespace, config: Any, *, need: bool) -> LlmSettings | None:
    """Flags are a per-run grant; else the `[llm]` table; else nothing is sent."""
    if getattr(args, "provider", None):
        extra = {}
        if getattr(args, "max_input_chars", None):
            extra["max_input_chars"] = args.max_input_chars
        return LlmSettings(
            provider=args.provider, model=args.model, allow_paths=tuple(args.allow or ()),
            responses_dir=args.responses, base_url=args.base_url or "https://api.anthropic.com",
            **extra,
        )
    llm = getattr(config, "llm", None)
    if llm is None and need:
        raise DraftError(
            "no model is configured and nothing is sent by default. Pass --provider "
            f"({', '.join(PROVIDERS)}) with --allow GLOB (paths the model may see), or add an "
            "[llm] table to riskrated.toml"
        )
    return llm


def _allowed(settings: LlmSettings | None) -> Callable[[str], tuple[bool, str]]:
    """With no `[llm]` policy (prompt/validate/import: this tool sends nothing) only the built-in
    denylist applies; with one, its allow and deny lists apply too."""
    policy: LlmSettings | tuple[str, ...] = settings if settings is not None else ("**",)
    return lambda rel: path_allowed(rel, policy)


def _describe(b: BuiltRequest) -> list[str]:
    lines = [f"request {b.label}  sha256 {b.request_sha256[:12]}  {b.input_chars:,} chars"]
    for f in b.files:
        red = ", ".join(f"{k} {n}" for k, n in sorted(f.redactions.items()))
        extra = (" partial" if f.partial else "") + (f" redacted: {red}" if red else "")
        spans = ",".join(f"{a}-{c}" for a, c in f.ranges)
        lines.append(f"  send {f.path} lines {spans} ({f.chars:,} chars{extra})")
    for path, reason in b.skipped:
        lines.append(f"  skip {path}: {reason}")
    return lines


def _enrich_requests(path: Path) -> list[EnrichRequest]:
    doc = load_strict_yaml(path)
    if not isinstance(doc, dict) or doc.get("schema") != "rr-standards-proposals":
        raise DraftError(f"{path}: not an rr-standards-proposals file (from `rr plan apply`)")
    out = []
    for p in doc.get("proposals", []):
        row = p.get("draft_row") or {}
        if p.get("kind") == "add_row" and str(row.get("description", "")).startswith("UNRATED"):
            impl = tuple(row["implementation"])
            out.append(EnrichRequest(proposal_id=p["id"], implementation=impl, note=""))
    return out


def _collect(
    outcomes: Sequence[DraftOutcome],
) -> tuple[list[proposals.Item], list[proposals.Rejected], list[tuple[str, str]], list[str],
           list[str]]:
    items, rejected, failures, questions, models = [], [], [], [], []
    for o in outcomes:
        if not o.ok:
            failures.append((o.request.label, o.error or "failed"))
            continue
        assert o.result is not None and o.batch is not None and o.completion is not None
        models.append(o.completion.model_id)
        questions += list(o.batch.open_questions)
        for a in o.result.accepted:
            items.append(proposals.Item(a, o.request.label, o.enrich_proposal_id))
        for r in o.result.rejected:
            rejected.append(proposals.Rejected(o.request.label, r))
    return items, rejected, failures, questions, sorted(set(models))


def _finish(
    run: DraftRun, outcomes: Sequence[DraftOutcome], *, audit: AuditLog,
    check: tuple[domaincheck.CheckSettings, Any] | None = None,
) -> int:
    doc = run.document(STATUS_COMPLETE)
    summary = None
    if check is not None:
        summary = domaincheck.check_proposals(doc, check[1], check[0])
    path = proposals.write_atomic(run.proposals_path, doc)
    failures = [o for o in outcomes if not o.ok]
    print(f"{len(doc['proposals'])} proposed, {len(doc['rejected'])} rejected by the checks, "
          f"{len(failures)} request(s) failed. Wrote {path}")
    for line in render_coverage(doc.get("coverage"))[:2]:
        print(line)
    print(f"PROPOSED only. Not evidence, not ratings. Review with: rr draft show {path.parent}")
    for o in failures:
        print(f"FAILED {o.request.label}: {o.error}", file=sys.stderr)
    if failures:
        print(f"Ask again for the failed requests with: rr draft run --resume {run.run_id} "
              "(same flags)", file=sys.stderr)
    unreachable = False
    if summary is not None:
        print(summary.describe())
        for pid, model, answer in summary.disagreements:
            print(f"  {pid}: model says {model}, the check says {answer}")
        if summary.aborted:
            print(f"domain check FAILED: {summary.aborted}", file=sys.stderr)
            unreachable = True
    print(f"request log: {audit.dir}")
    if failures and len(failures) == len(outcomes):
        return 2
    return 1 if failures or unreachable else 0


# --- subcommands -------------------------------------------------------------------------


def _languages(argv: list[str]) -> int:
    p = _p("languages")
    _common(p, path=True)
    args = p.parse_args(argv)
    root = Path(args.path).resolve()
    config = _load_config(root, args.config)
    policy = FolderPolicy.for_settings(root, config.scan if config is not None else None)
    paths = languages.list_project_files(root, policy)
    found = languages.detect(root, paths)
    if not found:
        print("no source files found")
        return 0
    print(f"{'language':<12}{'files':>7}{'lines':>9}  support")
    for lang in found:
        print(f"{lang.name:<12}{lang.files:>7}{lang.lines:>9}  {lang.support}")
        if lang.notes:
            print(f"    {lang.notes}")
    print("\nsupport 'decisions' = guards found by the decision engine; "
          "'outline' = the model reads the source text only.")
    suggestions = languages.suggestion_text(languages.suggest_excludes(root, paths))
    if suggestions:
        print(f"\n{suggestions}")
    return 0


def _context(argv: list[str]) -> int:
    p = _p("context")
    p.add_argument("action", choices=("init", "check"))
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--force", action="store_true")
    args = p.parse_args(argv)
    target = Path(args.path).resolve() / ctx.CONTEXT_FILE
    if args.action == "init":
        ctx.write_template(target, force=args.force)
        print(f"wrote {target}; fill it in, then put your name under confirmed_by")
        return 0
    brief = ctx.load_brief(target)
    if brief.empty:
        print(f"{target}: empty or missing. Drafts will say confidence is low.")
        return 1
    if not brief.confirmed_by:
        print(f"{target}: filled in but confirmed_by is empty; drafts will say it is unconfirmed.")
        return 1
    print(f"{target}: ok (confirmed by {brief.confirmed_by})")
    return 0


def _domains(argv: list[str]) -> int:
    p = _p("domains")
    _common(p)
    p.add_argument("--brief", help="context brief file (default: <root>/riskrated.context.yaml)")
    p.add_argument("--register", help="existing register whose domains to use (optional)")
    p.add_argument("--json", action="store_true", help="print JSON")
    args = p.parse_args(argv)
    root = Path(args.path).resolve()
    config = _load_config(root, args.config)
    brief = load_project_brief(root, Path(args.brief) if args.brief else None)
    _, vocab, notes = project_domains(
        root, config, Path(args.register) if args.register else None, brief)
    if args.json:
        print(json.dumps({"domains": plain(vocab), "notes": notes}, indent=2, sort_keys=True))
        return 0
    print(f"Domains in effect (the set comes from: {vocab.source}). Nothing was sent to a model.")
    print("A draft can only be filed under these; the model is shown each definition.\n")
    width = max(len(d.id) for d in vocab.domains)
    for d in vocab.domains:
        print(f"{d.id:<{width}}  [{d.source}]  {d.definition}")
    print(f"\nRegister ids: {vocab.id_scheme}" + (
        f", next numbers after the register's highest (width {vocab.id_width})"
        if vocab.id_scheme == "prefix-is-domain" else ", none suggested"))
    for n in notes:
        print(f"note: {n}")
    print("\nsource: brief = riskrated.context.yaml, config = riskrated.toml, "
          "register = your register's own domain, default = shipped with riskrated.")
    return 0


def _facts_cmd(argv: list[str]) -> int:
    p = _p("facts")
    _common(p)
    _facts_args(p)
    p.add_argument("--out", help="write the fact pack JSON here (default: print)")
    args = p.parse_args(argv)
    root = Path(args.path).resolve()
    facts = _facts(root, args, _load_config(root, args.config))
    text = json.dumps(facts.to_dict(), indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out} (sha256 {facts.sha256[:12]}): "
              f"{len(facts.components)} component(s), {len(facts.files)} file(s)")
    else:
        sys.stdout.write(text)
    return 0


def _prompt(argv: list[str]) -> int:
    p = _p("prompt")
    p.add_argument("--facts", required=True)
    p.add_argument("--root", default=".")
    p.add_argument("--config")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--component")
    g.add_argument("--enrich", metavar="PROPOSAL_ID=path::function[,...]")
    p.add_argument("--request", type=_positive, default=1, metavar="N",
                   help="which request of the component (default 1); a component bigger than "
                        "one request has several")
    p.add_argument("--max-input-chars", type=int, default=60000)
    p.add_argument("--text", action="store_true", help="print plain text, not JSON")
    args = p.parse_args(argv)
    root = Path(args.root).resolve()
    facts = _read_facts(args.facts)
    allowed = _allowed(_settings(args, _load_config(root, args.config), need=False))
    limits = resolve_limits(DraftLimits(), max_input_chars=args.max_input_chars, take_all=True)
    note = ""
    if args.component:
        plan = plan_run(facts, root, components=[args.component], clause_keys=(),
                        allowed=allowed, limits=limits)
        requests = identify_requests(plan, args.component, ())
        if not requests:
            raise DraftError(f"{args.component}: no source to send (nothing allowed or readable)")
        if args.request > len(requests):
            raise DraftError(f"{args.component} has {len(requests)} request(s), not {args.request}")
        built = build_identify(facts, requests[args.request - 1], plan.segmented)
        note = f"request {args.request} of {len(requests)} for {args.component}"
        if args.request > 1:
            note += " (the titles earlier requests proposed are added when a run makes it)"
    else:
        pid, _, impl = args.enrich.partition("=")
        if not impl:
            raise DraftError("--enrich takes PROPOSAL_ID=path::function[,path::function]")
        enrich = EnrichRequest(pid, tuple(impl.split(",")), "")
        segmented, unread = segment_paths(
            facts, root, sorted({i.split("::", 1)[0] for i in enrich.implementation}),
            allowed=allowed, max_input_chars=args.max_input_chars,
        )
        built = RiskDrafter(
            None, facts, root, allowed=allowed, segmented=segmented,  # type: ignore[arg-type]
            max_input_chars=args.max_input_chars, unread=unread,
        ).preview_enrich(enrich)
    if args.text:
        if note:
            print(f"### {note}\n")
        for m in built.messages:
            print(f"### {m.role}\n{m.content}\n")
        print("### schema\n" + json.dumps(built.schema, indent=2, sort_keys=True))
    else:
        print(json.dumps({
            "label": built.label, "request_sha256": built.request_sha256, "note": note,
            "messages": [{"role": m.role, "content": m.content} for m in built.messages],
            "response_schema": built.schema,
            "skipped": [{"path": a, "reason": b} for a, b in built.skipped],
        }, indent=2, sort_keys=True))
    return 0


def _positive(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def _plan_args(p: argparse.ArgumentParser) -> None:
    """The flags `plan` and `run` share: what to read, how much, and which model may see it."""
    p.add_argument("--component", action="append", default=[], help="only these (repeatable)")
    p.add_argument("--all", action="store_true",
                   help="read everything: no total limit and no per-component request limit "
                        "(limits you give on purpose still apply)")
    p.add_argument("--provider", choices=PROVIDERS, help="a per-run grant; else the [llm] table")
    p.add_argument("--model")
    p.add_argument("--allow", action="append", metavar="GLOB", help="paths the model may see")
    p.add_argument("--responses", help="file provider: directory of recorded responses")
    p.add_argument("--base-url")
    p.add_argument("--max-requests", type=_positive, metavar="N",
                   help=f"a safety cap: `run` refuses a plan with more requests than this "
                        f"(default {DEFAULT_MAX_REQUESTS}, or [draft].max_requests)")
    p.add_argument("--max-total-chars", type=_positive, metavar="N",
                   help="the budget: most characters sent in the whole run. Without --all the "
                        f"default is {DEFAULT_MAX_TOTAL_CHARS:,} (20 requests of 60,000); with "
                        "--all there is none. The plan keeps the most informative code that fits "
                        "and lists everything it cut")
    p.add_argument("--max-chunks", type=_positive, metavar="N",
                   help="most requests for one component. Without --all the default is "
                        f"{DEFAULT_MAX_CHUNKS}; with --all there is none")
    p.add_argument("--max-input-chars", type=_positive, metavar="N",
                   help="characters of source per request (default 60000, or [draft] / [llm])")


def _limits(args: argparse.Namespace, config: Any, settings: LlmSettings | None) -> ResolvedLimits:
    draft = config.draft.limits if config is not None else DraftLimits()
    return resolve_limits(
        draft, llm_max_input_chars=settings.max_input_chars if settings else None,
        max_input_chars=args.max_input_chars, max_requests=args.max_requests,
        max_total_chars=args.max_total_chars, max_chunks=args.max_chunks, take_all=args.all,
    )


def _clause_keys(facts: Facts) -> tuple[str, ...]:
    return tuple(sorted(facts.clause_keys()))


def _names(args: argparse.Namespace, facts: Facts) -> list[str]:
    known = [c.name for c in facts.components]
    unknown = set(args.component) - set(known)
    if unknown:
        raise DraftError(f"no such component(s): {', '.join(sorted(unknown))}")
    return list(dict.fromkeys(args.component)) or known


def _run_command(args: argparse.Namespace) -> str:
    """The `rr draft run` line that does what the plan says (flags the person gave, repeated)."""
    tokens: list[str] = []
    if args.path != ".":
        tokens.append(args.path)
    for flag, value in (("--config", args.config), ("--brief", args.brief),
                        ("--register", args.register), ("--provider", args.provider),
                        ("--model", args.model), ("--responses", args.responses),
                        ("--base-url", args.base_url)):
        if value:
            tokens += [flag, str(value)]
    for flag, values in (("--standard", args.standard), ("--component", args.component),
                         ("--allow", args.allow or ())):
        for v in values:
            tokens += [flag, v]
    if args.profile != "generic-software":
        tokens += ["--profile", args.profile]
    if args.all:
        tokens.append("--all")
    for flag, num in (("--max-requests", args.max_requests),
                      ("--max-total-chars", args.max_total_chars),
                      ("--max-chunks", args.max_chunks),
                      ("--max-input-chars", args.max_input_chars)):
        if num:
            tokens += [flag, str(num)]
    return run_command(tokens)


def _plan_cmd(argv: list[str]) -> int:
    p = _p("plan")
    _common(p)
    _facts_args(p)
    _plan_args(p)
    p.add_argument("--json", metavar="FILE", help="also write the plan as JSON here ('-': stdout)")
    args = p.parse_args(argv)
    root = Path(args.path).resolve()
    config = _load_config(root, args.config)
    settings = _settings(args, config, need=False)
    facts = _facts(root, args, config)
    limits = _limits(args, config, settings)
    plan = plan_run(
        facts, root, components=_names(args, facts), clause_keys=_clause_keys(facts),
        allowed=_allowed(settings), limits=limits,
    )
    max_out = settings.max_output_tokens if settings else LlmSettings.max_output_tokens
    command = _run_command(args)
    if args.json == "-":
        print(json.dumps(plan_json(plan, facts, max_output_tokens=max_out, command=command),
                         indent=2, sort_keys=True))
        return 0
    print(render_plan(plan, facts, max_output_tokens=max_out, command=command,
                      provider=settings.provider if settings else None))
    if settings is None:
        print("No model is configured: only the built-in deny list was applied to the files "
              "above. Your [llm] allow and deny lists would exclude more.")
    if args.json:
        Path(args.json).write_text(
            json.dumps(plan_json(plan, facts, max_output_tokens=max_out, command=command),
                       indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {args.json}")
    return 0


def _say(message: str) -> None:
    print(message, file=sys.stderr)


def _start(
    args: argparse.Namespace, root: Path, settings: LlmSettings, audit: AuditLog
) -> Path:
    """Check the folders and return the run folder (new, or the one being resumed)."""
    out_dir = root / str(args.out)
    for line in temporary_warnings({"output folder": out_dir, "request log folder": audit.dir}):
        _say(line)
    if audit.is_git_ignored() is False:
        _say(f"warning: {audit.dir} is not git-ignored; request logs hold your source text")
    if args.resume:
        return resume_dir(out_dir, args.resume)
    run_dir = out_dir / audit.run_id
    if (run_dir / proposals.PROPOSALS_NAME).exists():
        raise DraftError(f"{run_dir} already has a drafts file; refusing to overwrite it")
    return run_dir


def _run(argv: list[str]) -> int:
    p = _p("run")
    _common(p)
    _facts_args(p)
    _plan_args(p)
    p.add_argument("--enrich", metavar="PROPOSALS",
                   help="rr plan apply proposals: fill UNRATED rows")
    p.add_argument("--jobs", type=_positive, default=1, metavar="N",
                   help="components drafted at once (default 1). Each component's requests still "
                        "run in order; one very large component limits the speedup")
    p.add_argument("--resume", metavar="RUN_ID",
                   help="continue an earlier run: answers it stored are checked again and not "
                        "asked for again; failed or missing requests are asked")
    p.add_argument("--domain-check", nargs="?", const="choice", choices=domaincheck.FORMS,
                   metavar="FORM", help="after drafting, ask a local TypedAsk Decider whether it "
                   "agrees with each draft's domain (choice: which domain; yesno: is it this "
                   "one). Off by default; loopback only; never changes the domain")
    _check_args(p)
    p.add_argument("--dry-run", action="store_true", help="show what would be sent; send nothing")
    p.add_argument("--out", default=DEFAULT_OUT)
    args = p.parse_args(argv)
    root = Path(args.path).resolve()
    config = _load_config(root, args.config)
    settings = _settings(args, config, need=True)
    assert settings is not None
    if args.resume and (args.enrich or args.dry_run):
        raise DraftError("--resume continues an earlier identify run; it cannot be combined "
                         "with --enrich or --dry-run")
    check = None
    if args.domain_check:  # refuse a non-loopback URL now, before any model request is paid for
        cs = _check_settings(args, config, args.domain_check)
        check = (cs, domaincheck.make_backend(cs))
    facts = _facts(root, args, config)
    limits = _limits(args, config, settings)
    allowed = _allowed(settings)
    if args.enrich:
        return _run_enrich(args, root, facts, settings, limits, allowed, check)
    plan = plan_run(
        facts, root, components=_names(args, facts), clause_keys=_clause_keys(facts),
        allowed=allowed, limits=limits,
    )
    if args.dry_run:
        print(render_plan(plan, facts, max_output_tokens=settings.max_output_tokens,
                          command=_run_command(args), provider=settings.provider))
        print("\nRequests this run would make:")
        print("\n".join(request_lines(plan)))
        print(f"\nDRY RUN: {len(plan.selected)} request(s), {plan.planned_chars:,} chars. "
              f"Provider {settings.provider}. Nothing was sent.")
        if check is not None:
            print(f"The domain check ({check[0].form}) would then ask the Decider at "
                  f"{check[0].url} one question per draft; no source file is sent to it.")
        return 0
    if not plan.selected:
        raise DraftError(
            "nothing to send: no file is allowed and readable, or every request is over a limit. "
            "Run `rr draft plan` with the same flags to see why"
        )
    if plan.over_request_cap:
        raise DraftError(
            f"{len(plan.selected)} requests exceeds --max-requests {limits.max_requests}; "
            "narrow with --component, lower the budget (--max-total-chars), or raise "
            "--max-requests. `rr draft plan` shows what each request holds"
        )
    audit = AuditLog(root, settings.log_dir, run_id=args.resume)
    run_dir = _start(args, root, settings, audit)
    drafter = RiskDrafter(
        build_provider(settings, root), facts, root, allowed=allowed, segmented=plan.segmented,
        max_input_chars=limits.max_input_chars, audit=audit, unread=plan.unread_files,
    )
    run = DraftRun(
        facts=facts, plan=plan, drafter=drafter, jobs=identify_jobs(plan, _clause_keys(facts)),
        provider=settings.provider, run_id=audit.run_id, run_dir=run_dir, limits=limits,
        workers=args.jobs, resume=bool(args.resume), progress=_say,
    )
    return _execute(run, audit, check)


def _run_enrich(
    args: argparse.Namespace, root: Path, facts: Facts, settings: LlmSettings,
    limits: ResolvedLimits, allowed: Callable[[str], tuple[bool, str]],
    check: tuple[domaincheck.CheckSettings, Any] | None,
) -> int:
    requests = _enrich_requests(Path(args.enrich))
    if not requests:
        print("no UNRATED add_row proposals in that file; nothing to do")
        return 0
    if len(requests) > limits.max_requests:
        raise DraftError(f"{len(requests)} requests exceeds --max-requests {limits.max_requests}; "
                         "raise the limit")
    paths = sorted({i.split("::", 1)[0] for r in requests for i in r.implementation})
    segmented, unread = segment_paths(
        facts, root, paths, allowed=allowed, max_input_chars=limits.max_input_chars
    )
    audit = AuditLog(root, settings.log_dir)
    if args.dry_run:
        drafter = RiskDrafter(
            None, facts, root, allowed=allowed, segmented=segmented,  # type: ignore[arg-type]
            max_input_chars=limits.max_input_chars, unread=unread,
        )
        total = 0
        for r in requests:
            built = drafter.preview_enrich(r)
            total += built.input_chars
            print("\n".join(_describe(built)))
        print(f"\nDRY RUN: {len(requests)} request(s), {total:,} chars, "
              f"~{total // 4:,} tokens (estimate: characters / 4). "
              f"Provider {settings.provider}. Nothing was sent.")
        return 0
    run_dir = _start(args, root, settings, audit)
    drafter = RiskDrafter(
        build_provider(settings, root), facts, root, allowed=allowed, segmented=segmented,
        max_input_chars=limits.max_input_chars, audit=audit, unread=unread,
    )
    run = DraftRun(
        facts=facts, plan=None, drafter=drafter, jobs=enrich_jobs(requests, facts.sha256),
        provider=settings.provider, run_id=audit.run_id, run_dir=run_dir, limits=limits,
        workers=args.jobs, progress=_say,
    )
    return _execute(run, audit, check)


def _execute(
    run: DraftRun, audit: AuditLog, check: tuple[domaincheck.CheckSettings, Any] | None
) -> int:
    try:
        outcomes = run.execute()
    except KeyboardInterrupt:
        print(f"\ninterrupted. What was answered is saved in {run.run_dir}; continue with: "
              f"rr draft run --resume {run.run_id} (same flags)", file=sys.stderr)
        return 130
    return _finish(run, outcomes, check=check, audit=audit)


def _answer(argv: list[str], *, write: bool) -> int:
    p = _p("import" if write else "validate")
    p.add_argument("response", help="JSON the model returned (matches rr-draft-response)")
    p.add_argument("--facts", required=True)
    p.add_argument("--root", default=".")
    p.add_argument("--config")
    p.add_argument("--enrich", metavar="PROPOSAL_ID=path::function[,...]")
    p.add_argument("--label", default="imported")
    p.add_argument("--model-id", default="unverified-host-agent",
                   help="model name as claimed by whoever answered (recorded as claimed)")
    p.add_argument("--out", default=DEFAULT_OUT)
    args = p.parse_args(argv)
    root = Path(args.root).resolve()
    facts = _read_facts(args.facts)
    try:
        doc = json.loads(Path(args.response).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DraftError(f"cannot read response {args.response}: {exc}") from exc
    enrich = None
    if args.enrich:
        pid, _, impl = args.enrich.partition("=")
        enrich = EnrichRequest(pid, tuple(impl.split(",")), "")
    settings = _settings(args, _load_config(root, args.config), need=False)
    allowed = _allowed(settings)
    result = validate_batch(parse_batch(doc), facts, root, allowed=lambda r: allowed(r)[0],
                            enrich=enrich)
    for a in result.accepted:
        print(f"ACCEPT {a.id} {a.draft.title}" + "".join(f"\n  warning: {w}" for w in a.warnings))
    for r in result.rejected:
        print(f"REJECT #{r.index} {r.title!r}: " + "; ".join(r.reasons))
    if not write:
        return 1 if result.rejected else 0
    batch = parse_batch(doc)
    items = [proposals.Item(a, args.label, enrich.proposal_id if enrich else None)
             for a in result.accepted]
    rej = [proposals.Rejected(args.label, r) for r in result.rejected]
    run = proposals.RunInfo(proposals.new_run_id(), "agent-skill", (args.model_id,),
                            facts.sha256, True)
    out = proposals.write_drafts(
        root / args.out,
        proposals.build_document(run, items, rej, list(batch.open_questions), [],
                                 vocabulary=facts.domains))
    print(f"wrote {out}")
    return 1 if result.rejected else 0


def _groom(argv: list[str]) -> int:
    from . import groom_cli

    return groom_cli.main(argv)


def _domain_check(argv: list[str]) -> int:
    p = _p("domain-check")
    p.add_argument("target", nargs="?", default=DEFAULT_OUT, help="drafts file or run dir")
    p.add_argument("--form", choices=domaincheck.FORMS, default="choice",
                   help="choice: which domain does this risk belong to; yesno: is <DOMAIN> the "
                        "correct domain (default choice)")
    p.add_argument("--root", default=".")
    p.add_argument("--config")
    p.add_argument("--redo", action="store_true", help="ask again for drafts already checked")
    p.add_argument("--dry-run", action="store_true", help="list the questions; ask nothing")
    _check_args(p)
    args = p.parse_args(argv)
    path = Path(args.target)
    if path.is_dir() and not (path / proposals.PROPOSALS_NAME).is_file():
        latest = proposals.latest_run(path)
        if latest is None:
            raise DraftError(f"no drafts under {path}")
        path = latest
    doc = proposals.read_drafts(path)
    config = _load_config(Path(args.root).resolve(), args.config)
    cs = _check_settings(args, config, args.form)
    backend = domaincheck.make_backend(cs)
    if args.dry_run:
        for pr in doc["proposals"]:
            if pr.get("domain"):
                q = domaincheck.QUESTION_CHOICE if cs.form == "choice" \
                    else domaincheck.question_yesno(pr["domain"])
                print(f"{pr['id']}: {q}")
        print(f"DRY RUN: would ask the Decider at {cs.url}. Nothing was sent.")
        return 0
    summary = domaincheck.check_proposals(doc, backend, cs, redo=args.redo)
    target = proposals.rewrite_drafts(path, doc)
    print(f"{summary.describe()}. Wrote {target}")
    for pid, model, answer in summary.disagreements:
        print(f"  {pid}: model says {model}, the check says {answer}")
    if summary.aborted:
        print(f"domain check FAILED: {summary.aborted}", file=sys.stderr)
    return 1 if summary.aborted or summary.errors or summary.disagreed else 0


def _show(argv: list[str]) -> int:
    p = _p("show")
    p.add_argument("target", nargs="?", default=DEFAULT_OUT)
    p.add_argument("--reveal", action="store_true", help="show the model's suggested ratings")
    p.add_argument("--model", help="the model you now expect; a different one marks drafts STALE")
    args = p.parse_args(argv)
    path = Path(args.target)
    if path.is_dir() and not (path / proposals.PROPOSALS_NAME).is_file():
        latest = proposals.latest_run(path)
        if latest is None:
            raise DraftError(f"no drafts under {path}")
        path = latest
    doc = proposals.read_drafts(path)
    print(proposals.render_show(doc, reveal=args.reveal,
                                stale=proposals.stale_reasons(doc, current_model=args.model)))
    return 0


def _target_path(target: str) -> Path:
    path = Path(target)
    if path.is_dir() and not (path / proposals.PROPOSALS_NAME).is_file():
        latest = proposals.latest_run(path)
        if latest is None:
            raise DraftError(f"no drafts under {path}")
        path = latest
    return path / proposals.PROPOSALS_NAME if path.is_dir() else path


def _list(argv: list[str]) -> int:
    p = _p("list")
    p.add_argument("target", nargs="?", default=DEFAULT_OUT, help="drafts file or run dir")
    p.add_argument("--needs-human", action="store_true",
                   help="print only the ids of drafts whose domain a person must settle")
    args = p.parse_args(argv)
    doc = proposals.read_drafts(_target_path(args.target))
    for pr in doc["proposals"]:
        status = pr.get("domain_status")
        if args.needs_human:
            if status == signals.NEEDS_HUMAN:
                print(pr["id"])
            continue
        domain, secondary = signals.effective_domains(pr)
        picked = (domain or "-") + (f"+{secondary}" if secondary else "")
        title = pr["draft_row"]["description"].split(". Harm:", 1)[0]
        print(f"{pr['id']}  {status or 'no-status':<11}  {picked:<12}  {title[:70]}")
    return 0


def _decisions_file(path: Path) -> list[resolution.Decision]:
    """`decisions:` list of {id, domain, secondary_domain?, note?}. A missing `secondary_domain`
    keeps the model's; an explicit null means none."""
    doc = load_strict_yaml(path)
    rows = doc.get("decisions") if isinstance(doc, dict) else None
    if not isinstance(rows, list) or not rows:
        raise DraftError(f"{path}: expected a non-empty `decisions:` list")
    out = []
    for n, row in enumerate(rows):
        if not isinstance(row, dict) or set(row) - {"id", "domain", "secondary_domain", "note"} \
                or not isinstance(row.get("id"), str) or not isinstance(row.get("domain"), str):
            raise DraftError(
                f"{path}: decisions[{n}] needs string `id` and `domain`, and may have "
                "`secondary_domain` and `note`")
        out.append(resolution.Decision(
            draft_id=row["id"], domain=row["domain"],
            secondary_domain=row.get("secondary_domain"),
            keep_secondary="secondary_domain" not in row, note=str(row.get("note") or "")))
    return out


def _resolve(argv: list[str]) -> int:
    p = _p("resolve")
    p.add_argument("ids", nargs="*", metavar="DRAFT_ID", help="the draft(s) to settle")
    p.add_argument("--id", action="append", default=[], dest="more_ids", metavar="DRAFT_ID",
                   help="another draft with the same decision (repeatable)")
    p.add_argument("--drafts", default=DEFAULT_OUT, metavar="DIR|FILE",
                   help="drafts file or run dir (default: the latest run under .riskrated/drafts)")
    p.add_argument("--domain", metavar="CODE", help="the primary domain; one of the file's domains")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--secondary", metavar="CODE", help="the secondary domain")
    g.add_argument("--no-secondary", action="store_true", help="no secondary domain")
    p.add_argument("--note", default="", help="why, in a line")
    p.add_argument("--by", help="who decided (default: git user.name, else 'unknown')")
    p.add_argument("--decisions", metavar="FILE",
                   help="a YAML file of decisions (`decisions: [{id, domain, secondary_domain, "
                        "note}]`) instead of --domain")
    args = p.parse_intermixed_args(argv)
    wanted = [*args.ids, *args.more_ids]
    decisions: list[resolution.Decision]
    if args.decisions:
        if wanted or args.domain or args.secondary or args.no_secondary or args.note:
            raise DraftError("--decisions replaces DRAFT_ID, --domain, --secondary and --note")
        decisions = _decisions_file(Path(args.decisions))
    else:
        if not wanted or not args.domain:
            raise DraftError("give at least one DRAFT_ID and --domain CODE (or --decisions FILE)")
        decisions = [
            resolution.Decision(
                draft_id=i, domain=args.domain, secondary_domain=args.secondary,
                keep_secondary=not (args.secondary or args.no_secondary), note=args.note)
            for i in dict.fromkeys(wanted)
        ]
    path = _target_path(args.drafts)
    doc = proposals.read_drafts(path)
    changed = resolution.resolve(doc, decisions, by=args.by or resolution.git_user_name())
    if changed:
        proposals.rewrite_drafts(path, doc)
    left = [pr["id"] for pr in doc["proposals"] if pr.get("domain_status") == signals.NEEDS_HUMAN]
    print(f"resolved {len(changed)} draft(s), {len(decisions) - len(changed)} already as asked. "
          f"{'Wrote ' + str(path) if changed else 'Nothing written'}")
    for pr in doc["proposals"]:
        if pr["id"] in changed:
            print(f"  {pr['id']}: {pr['suggested_id'] or 'no id suggested'} "
                  f"({signals.effective_domains(pr)[0]})")
    print(f"{len(left)} draft(s) still need a person" + (f": {', '.join(left)}" if left else ""))
    return 0


def _apply(argv: list[str]) -> int:
    p = _p("apply")
    p.add_argument("drafts", nargs="?", default=None, metavar="DRAFTS",
                   help="drafts file or run dir (default: the latest run under "
                        "<root>/.riskrated/drafts)")
    p.add_argument("--config", help="riskrated.toml (default: <root>/riskrated.toml if present)")
    p.add_argument("--root", help="project root (default: .)")
    p.add_argument("--only", action="append", default=[], metavar="ID[,ID...]",
                   help="apply only these proposals (DR- id or suggested register id)")
    p.add_argument("--dry-run", action="store_true", help="say what would be added; write nothing")
    p.add_argument("--renumber", action="store_true",
                   help="when a proposal's suggested id is already taken, give it the next free "
                        "number under the same prefix instead of skipping it (different runs "
                        "number their ids from 1, so their ids collide)")
    p.add_argument("--register-path", metavar="PATH",
                   help=f"register file, relative to the root (default: [register].path, else "
                        f"{apply.RECOMMENDED_REGISTER})")
    args = p.parse_args(argv)
    root = Path(args.root or ".")
    if not root.is_dir():
        raise DraftError(f"project root {root} is not a directory")
    only = [t.strip() for chunk in args.only for t in chunk.split(",") if t.strip()]

    config_path = Path(args.config) if args.config else root / "riskrated.toml"
    if args.config and not config_path.is_file():
        raise DraftError(f"config {config_path} not found")
    config = load_config(config_path, root.resolve() if args.root else None) \
        if config_path.is_file() else None

    if args.register_path is not None:
        target = apply.contained(root, args.register_path, "--register-path")
    elif config is not None:
        target = apply.check_inside(root, config.resolve(config.register_path), "[register].path")
    else:
        target = apply.contained(root, apply.RECOMMENDED_REGISTER, "register path")
    apply.check_inside(root, apply.explained_path(target), "explained file")

    drafts = Path(args.drafts) if args.drafts else root / DEFAULT_OUT
    doc = proposals.read_drafts(_target_path(str(drafts)))
    plan = apply.plan_apply(doc, target, only=only, renumber=args.renumber)
    if not args.dry_run:
        apply.write_apply(doc, plan, only)

    shown = os.path.relpath(target, root.resolve())
    shown_md = os.path.relpath(plan.explained, root.resolve())
    verb = "would add" if args.dry_run else "added"
    state = "exists" if plan.register_exists else "new file"
    print(f"{'dry run, nothing written. ' if args.dry_run else ''}register: {shown} ({state})")
    print(f"rows: {len(plan.add)} {verb}, {len(plan.already)} already applied, "
          f"{len(plan.skipped)} skipped")
    renamed = dict((new, old) for old, new in plan.renumbered)
    for row in plan.add:
        note = f", suggested {renamed[row.row_id]}" if row.row_id in renamed else ""
        print(f"  {verb} {row.row_id} (from {row.proposal_id}{note})")
    for ident, why in plan.skipped:
        print(f"  skipped {ident}: {why}")
    print(f"explained: {shown_md}")
    if plan.unresolved:
        print(f"domain: {plan.unresolved} row(s) have an unresolved domain (needs a person; "
              "see the explained file)")
    else:
        print("domain: none unresolved")
    configured = config is not None and config.resolve(config.register_path) == target.resolve()
    if not configured:
        print("")
        print("riskrated.toml does not point at this register. Add:" if config is None
              else "riskrated.toml points at a different register. Set:")
        print("  [register]")
        print(f'  path = "{shown}"')
        print(f'  format = "{apply.REGISTER_FORMAT}"')
    print("")
    print(apply.NEXT_STEP)
    return 0


def _eval(argv: list[str]) -> int:
    p = _p("eval")
    p.add_argument("--gold", required=True, help="hand-written register (legacy-v0)")
    p.add_argument("--drafts", required=True, nargs="+", help="drafts files or run dirs")
    p.add_argument("--thresholds", help="REQUIRED thresholds file, written before the first run")
    p.add_argument("--labels")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    thresholds, sha = evaluate.load_thresholds(Path(args.thresholds) if args.thresholds else None)
    labels, raters = evaluate.load_labels(Path(args.labels) if args.labels else None)
    docs = [proposals.read_drafts(Path(d)) for d in args.drafts]
    report = evaluate.evaluate(docs, Path(args.gold), thresholds=thresholds, thresholds_sha256=sha,
                               labels=labels, raters=raters)
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True) if args.json else report.render())
    return 1 if report.failed else 0


_SUBS = {
    "languages": _languages, "context": _context, "domains": _domains, "facts": _facts_cmd,
    "prompt": _prompt, "plan": _plan_cmd, "run": _run, "domain-check": _domain_check,
    "show": _show, "list": _list, "resolve": _resolve, "apply": _apply, "eval": _eval,
    "groom": _groom,
}


def main(argv: Sequence[str]) -> int:
    args = list(argv)
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if args else 2
    sub, rest = args[0], args[1:]
    try:
        if sub == "validate":
            return _answer(rest, write=False)
        if sub == "import":
            return _answer(rest, write=True)
        handler = _SUBS.get(sub)
        if handler is None:
            print(f"rr draft: unknown subcommand {sub!r}\n{__doc__}", file=sys.stderr)
            return 2
        return handler(rest)
    except RiskratedError as exc:
        print(f"rr draft: {exc}", file=sys.stderr)
        return 2
