"""rr ci: run the deterministic checks in a pipeline.

    rr ci pr      [--base REF] [options]    report on a pull request: which findings it touches
    rr ci gate    [options]                 publish gate: fail on any finding, whole repository
    rr ci publish github [options]          annotations, job summary and a pull request comment
    rr ci template [PLATFORM] [--out FILE]  print a pipeline file for a platform (none: list them)
    rr ci export-goal [options]             turn the findings of the last run into a correction goal

Options for pr and gate: --config FILE, --out DIR, --format LIST, --step NAME (repeatable),
--no-run (reuse the existing run record). Exit 0 clean, 1 blocking findings, 2 the tool or the
configuration is broken (a step that could not give a verdict is never read as a pass).
"""

from __future__ import annotations

import argparse
import sys
from importlib import resources
from pathlib import Path

from ..config import load_config
from ..errors import ConfigError, RiskratedError
from ..provisional import load_register_noticed
from . import formats, goal, publish, runner
from .settings import FORMATS, STEP_NAMES, CiSettings

PLATFORMS = {
    "github": ("github-actions.yml", ".github/workflows/riskrated.yml"),
    "gitlab": ("gitlab-ci.yml", ".gitlab-ci.yml (a job)"),
    "circleci": ("circleci.yml", ".circleci/config.yml (jobs)"),
    "buildkite": ("buildkite.yml", ".buildkite/pipeline.yml"),
    "azure": ("azure-pipelines.yml", "azure-pipelines.yml"),
    "bitbucket": ("bitbucket-pipelines.yml", "bitbucket-pipelines.yml"),
    "jenkins": ("Jenkinsfile", "Jenkinsfile"),
    "codebuild": ("codebuild-buildspec.yml", "buildspec.yml"),
    "generic": ("generic.sh", "any pipeline that can run a shell script"),
}


def _run_parser(prog: str, *, pr: bool) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog, allow_abbrev=False)
    p.add_argument("--config", default="riskrated.toml", help="path to riskrated.toml")
    p.add_argument("--out", default=None, help="output directory (default: [ci].out_dir)")
    p.add_argument("--format", default=None,
                   help=f"comma-separated formats ({', '.join(FORMATS)}; default: [ci].formats)")
    p.add_argument("--step", action="append", default=[], choices=STEP_NAMES,
                   help="run only this step (repeatable; default: every configured step)")
    p.add_argument("--no-run", action="store_true",
                   help="do not run the suites; use the run record already on disk")
    if pr:
        p.add_argument("--base", default=None, help="the pull request's base ref")
    return p


def _formats(arg: str | None, settings: CiSettings) -> tuple[str, ...]:
    if arg is None:
        return settings.formats
    chosen = tuple(x.strip() for x in arg.split(",") if x.strip())
    bad = [x for x in chosen if x not in FORMATS]
    if not chosen or bad:
        raise ConfigError(f"--format must list some of {', '.join(FORMATS)}; got {arg!r}")
    return chosen


def _cmd_run(mode: str, argv: list[str]) -> int:
    ns = _run_parser(f"rr ci {mode}", pr=mode == "pr").parse_args(argv)
    config = load_config(Path(ns.config), None)
    settings = config.ci or CiSettings()
    register = load_register_noticed(config.resolve(config.register_path), config.register_format)
    out_dir = config.resolve(ns.out) if ns.out else config.resolve(settings.out_dir)
    base = runner.resolve_base(config.root, getattr(ns, "base", None), settings) \
        if mode == "pr" else None
    report = runner.execute(
        config, register, settings, mode, out_dir, base=base, run_suites=not ns.no_run,
        only=tuple(ns.step), progress=lambda m: print(m, file=sys.stderr),
    )
    written = formats.write_all(report, out_dir, _formats(ns.format, settings),
                                config.register_path)
    print(formats.render_markdown(report).replace(formats.MARKER + "\n", "", 1))
    for path in written:
        print(f"rr ci: wrote {path}", file=sys.stderr)
    return report.exit_code


def _cmd_publish(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr ci publish", allow_abbrev=False)
    p.add_argument("platform", choices=["github"])
    p.add_argument("--config", default="riskrated.toml")
    p.add_argument("--out", default=None, help="directory `rr ci` wrote to (default: [ci].out_dir)")
    p.add_argument("--comment", action="store_true",
                   help="post or update one pull request comment (needs GITHUB_TOKEN)")
    p.add_argument("--no-annotate", action="store_true", help="do not print ::error annotations")
    ns = p.parse_args(argv)
    config = load_config(Path(ns.config), None)
    settings = config.ci or CiSettings()
    out_dir = config.resolve(ns.out) if ns.out else config.resolve(settings.out_dir)
    result, summary = out_dir / formats.FILENAMES["json"], out_dir / formats.FILENAMES["md"]
    for path in (result, summary):
        if not path.is_file():
            raise ConfigError(f"{path} is missing; run `rr ci pr` or `rr ci gate` first, with "
                              "the json and md formats")
    for line in publish.publish_github(result, summary, comment=ns.comment,
                                       annotate=not ns.no_annotate):
        print(line)
    return 0


def _cmd_export_goal(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr ci export-goal", allow_abbrev=False)
    p.add_argument("--config", default="riskrated.toml", help="path to riskrated.toml")
    p.add_argument("--result", default=None,
                   help="the ci-result.json to read (default: [ci].out_dir/ci-result.json)")
    p.add_argument("--format", default="text", choices=["text", "json"])
    sel = p.add_mutually_exclusive_group()
    sel.add_argument("--only", choices=["touched"], default=None,
                     help="findings in code the change touches (default for a pr run)")
    sel.add_argument("--all", action="store_true",
                     help="every finding the ratchet has not accepted (default for a gate run)")
    p.add_argument("--out", default=None, help="write to FILE instead of stdout")
    ns = p.parse_args(argv)
    config = load_config(Path(ns.config), None)
    settings = config.ci or CiSettings()
    default_dir = config.resolve(settings.out_dir)
    result = Path(ns.result) if ns.result else default_dir / formats.FILENAMES["json"]
    record = goal.load_record(result)
    only = "all" if ns.all else ("touched" if ns.only or record["mode"] == "pr" else "all")
    run_out = None if result.resolve().parent == default_dir.resolve() else str(result.parent)
    doc = goal.build_goal(record, only=only, config=ns.config, out=run_out)
    text = goal.render_json(doc) if ns.format == "json" else goal.render_text(doc)
    if ns.out:
        try:
            Path(ns.out).write_text(text, encoding="utf-8")
        except OSError as exc:
            raise ConfigError(f"cannot write {ns.out}: {exc}") from None
        print(f"rr ci: wrote {ns.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


def _cmd_template(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr ci template", allow_abbrev=False)
    p.add_argument("platform", nargs="?", choices=sorted(PLATFORMS))
    p.add_argument("--out", default=None, help="write to FILE instead of stdout")
    ns = p.parse_args(argv)
    if ns.platform is None:
        for name, (_, home) in sorted(PLATFORMS.items()):
            print(f"{name:10} {home}")
        return 0
    text = (resources.files("riskrated.pipeline") / "templates" / PLATFORMS[ns.platform][0]
            ).read_text(encoding="utf-8")
    if ns.out:
        Path(ns.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def main(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print((__doc__ or "").strip())
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd in ("pr", "gate"):
            return _cmd_run(cmd, rest)
        if cmd == "publish":
            return _cmd_publish(rest)
        if cmd == "template":
            return _cmd_template(rest)
        if cmd == "export-goal":
            return _cmd_export_goal(rest)
    except RiskratedError as exc:
        print(f"rr ci: error: {exc}", file=sys.stderr)
        return 2
    except SystemExit as exc:  # argparse usage errors
        return exc.code if isinstance(exc.code, int) else 2
    print(f"rr ci: unknown command {cmd!r}; use pr, gate, publish, template or export-goal",
          file=sys.stderr)
    return 2
