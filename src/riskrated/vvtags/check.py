"""`rr vv check`: purely static cross-check of vv tags against the register, requirements, the
decisions lock, the spec catalogue, the harness exchange file and the `rr map` static index.

Nothing is executed: tags are read with a lexer / `ast` / `tokenize`, the lock is read as JSON, the
tests are never collected or imported. See docs/vv-check.md for every finding code.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from riskrated.assurance.requirements import Requirement, load_requirements
from riskrated.config import Config, load_config
from riskrated.decisions.lockfile import LOCK_FILENAME, Lock, LockError, loads
from riskrated.errors import ConfigError
from riskrated.mapping.decisions_map import DecisionProblem, DecisionRef, load_decisions
from riskrated.mapping.model import STRENGTHS, Link, strength_at_least
from riskrated.mapping.rowmap import ImplRef
from riskrated.provisional import load_register_noticed
from riskrated.register import Register
from riskrated.vvtags import exchange as ex
from riskrated.vvtags import grammar as gm
from riskrated.vvtags.catalogue import Catalogue, ancestors, build_catalogue, check_ids, covered
from riskrated.vvtags.model import (
    DEAD,
    DEC,
    ERROR,
    INFO,
    REQ,
    RESOLVED,
    ROW,
    UNBOUND,
    UNRESOLVED,
    VEC,
    WARN,
    CheckResult,
    Claim,
    Finding,
    Reach,
    Target,
)
from riskrated.vvtags.reach import (
    CANNOT_ASSESS,
    NONE,
    Reacher,
    best_for_decision,
    best_for_impls,
    class_tests,
    source_roots_for,
)
from riskrated.vvtags.settings import VvSettings, load_settings


@dataclass(slots=True)
class Inputs:
    root: Path
    settings: VvSettings
    config: Config | None = None
    register: Register | None = None
    requirements: dict[str, Requirement] = field(default_factory=dict)
    requirements_loaded: bool = False
    lock: Lock | None = None
    lock_path: Path | None = None
    catalogue: Catalogue | None = None
    harness: ex.HarnessDoc | None = None
    reach: bool = True


def _read(root: Path, rel: str, what: str) -> str:
    path = root / rel
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read the {what} {rel}: {exc}") from exc


def load_inputs(
    config_path: Path | None,
    root: Path | None,
    overrides: dict[str, object] | None = None,
    reach: bool = True,
) -> Inputs:
    """Load everything `rr vv check` reads. `config_path` None (or missing) = standalone mode:
    no register, no requirements, only what `overrides` / flags name."""
    config: Config | None = None
    settings = VvSettings()
    if config_path is not None and config_path.is_file():
        config = load_config(config_path, root)
        settings = load_settings(config_path)
        base = config.root
    else:
        base = (root or Path(".")).resolve()
    if overrides:
        settings = dataclasses.replace(settings, **overrides)  # type: ignore[arg-type]
    inputs = Inputs(base, settings, config, reach=reach)
    if config is not None:
        inputs.register = load_register_noticed(
            config.resolve(config.register_path), config.register_format
        )
        req_path = config.assurance.requirements_path
        if req_path is not None:
            inputs.requirements = {r.id: r for r in load_requirements(config.resolve(req_path))}
            inputs.requirements_loaded = True
    lock_rel = settings.lock
    if lock_rel is None and (base / LOCK_FILENAME).is_file() and config is not None:
        lock_rel = LOCK_FILENAME
    if lock_rel is not None:
        inputs.lock_path = base / lock_rel
        try:
            inputs.lock = loads(inputs.lock_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, LockError) as exc:
            raise ConfigError(f"decisions lock {lock_rel}: {exc}") from exc
    if settings.spec or settings.plan_ids or settings.scope:
        inputs.catalogue = build_catalogue(
            _read(base, settings.spec, "spec") if settings.spec else None,
            _read(base, settings.plan_ids, "plan-ids file") if settings.plan_ids else None,
            _read(base, settings.scope, "scope file") if settings.scope else None,
        )
    if settings.harness:
        try:
            inputs.harness = ex.loads_harness(_read(base, settings.harness, "harness file"))
        except ex.ExchangeError as exc:
            raise ConfigError(f"harness file {settings.harness}: {exc}") from exc
    return inputs


# ---------------------------------------------------------------------------------------------


def _finding(
    code: str,
    severity: str,
    message: str,
    claim: Claim | None = None,
    subject: str = "",
    tag: gm.Tag | None = None,
) -> Finding:
    t = claim.tag if claim is not None else tag
    col = claim.ref.col if claim is not None else (t.col if t is not None else None)
    return Finding(
        code,
        severity,
        message,
        t.path if t is not None else None,
        t.line if t is not None else None,
        col,
        subject,
    )


class _Run:
    def __init__(self, inputs: Inputs) -> None:
        self.inp = inputs
        self.s = inputs.settings
        self.res = CheckResult()
        self.entries: dict[str, dict[str, object]] = (
            inputs.lock.by_id() if inputs.lock is not None else {}
        )
        self.rr: dict[str, ex.RrDecision] = {}
        self.decision_refs: dict[str, DecisionRef] = {}
        self.stale: dict[str, DecisionProblem] = {}
        self.exchange_targets: dict[str, tuple[Target, ...]] = {}
        self.exchange_rows: dict[tuple[str, str], Target] = {}
        self.comparisons: list[ex.DecisionComparison] = []
        self.tags: list[gm.Tag] = []
        self.bind_native = {k: v for k, v in self.s.bind.items()}

    # -- loading --------------------------------------------------------------------------

    def add(self, f: Finding) -> None:
        self.res.findings.append(f)

    def rr_decision(self, did: str) -> ex.RrDecision | None:
        if did not in self.rr and did in self.entries:
            try:
                self.rr[did] = ex.rr_decision_from_entry(self.entries[did])
            except (KeyError, TypeError, ex.ExchangeError):
                return None
        return self.rr.get(did)

    def scan(self) -> None:
        files = gm.discover_files(
            self.inp.root,
            self.s.roots,
            self.s.languages,
            frozenset(self.s.exclude),
        )
        self.res.files_scanned = len(files)
        self.scan_results: list[gm.ScanResult] = []
        for rel, lang in files:
            sr = gm.scan_file(self.inp.root, rel, lang)
            self.scan_results.append(sr)
            for p in sr.problems:
                self.add(Finding(p.code, p.severity, p.message, p.path, p.line, p.col))
            self.tags.extend(sr.tags)
        self.res.tags = len(self.tags)
        self.res.refs = sum(len(t.refs) for t in self.tags)

    def load_decision_state(self) -> None:
        if self.inp.lock_path is None or self.inp.lock is None:
            return
        refs, problems, _sha = load_decisions(self.inp.root, self.inp.lock_path, self.s.lock_root)
        self.decision_refs = {r.id: r for r in refs}
        self.stale = {p.id: p for p in problems}

    def load_exchange(self) -> None:
        doc = self.inp.harness
        if doc is None:
            return
        bindings = {
            k: next((r.name for r in v if r.kind == gm.KIND_DEC), "")
            for k, v in self.s.bind.items()
            if any(r.kind == gm.KIND_DEC for r in v)
        }
        report = ex.compare(doc, [dict(e) for e in self.entries.values()], bindings)
        self.comparisons = report.comparisons
        for c in report.comparisons:
            if c.rr_id is None:
                continue
            self.exchange_targets[c.harness_id] = (Target(DEC, c.rr_id),)
            for row in c.row_vectors:
                if row["tag"] and row["vector"]:
                    self.exchange_rows[(c.harness_id, str(row["tag"]))] = Target(
                        VEC, c.rr_id, str(row["vector"])
                    )
                    self.exchange_targets[str(row["tag"])] = (
                        Target(VEC, c.rr_id, str(row["vector"])),
                    )
            if c.status == "disagree":
                codes = sorted({f.code for f in c.findings if f.severity == ex.ERROR})
                self.add(
                    Finding(
                        "harness-disagrees",
                        ERROR,
                        f"the harness's decision {c.harness_id} disagrees with lock decision "
                        f"{c.rr_id} ({', '.join(codes)}); run `rr vv compare` for details",
                        subject=c.harness_id,
                    )
                )

    # -- resolution (a) -------------------------------------------------------------------

    def native_targets(self, ref: gm.Ref) -> tuple[tuple[Target, ...], str]:
        """(targets, problem message); the message is empty when the ref resolves."""
        if ref.kind == gm.KIND_ROW:
            if self.inp.register is None:
                return (
                    (),
                    f"`row:{ref.name}`: no register is configured, so a row id cannot resolve",
                )
            if ref.name not in {r.id for r in self.inp.register.rows}:
                return (), f"`row:{ref.name}` is not a row of the register"
            return (Target(ROW, ref.name),), ""
        if ref.kind == gm.KIND_REQ:
            if not self.inp.requirements_loaded:
                return (), f"`req:{ref.name}`: no requirements file is configured"
            if ref.name not in self.inp.requirements:
                return (), f"`req:{ref.name}` is not in the requirements file"
            return (Target(REQ, ref.name),), ""
        if ref.kind == gm.KIND_DEC:
            if self.inp.lock is None:
                return (), f"`dec:{ref.name}`: no decisions lock is configured"
            if ref.name not in self.entries:
                return (), (
                    f"decision `{ref.name}` is not in the decisions lock (removed, renamed, "
                    "or mistyped): this tag is an orphan"
                )
            if ref.vector:
                return (Target(VEC, ref.name, ref.vector, ref.pin),), ""
            return (Target(DEC, ref.name, None, ref.pin),), ""
        return (), ""

    def resolve(self, tag: gm.Tag, ref: gm.Ref) -> Claim:
        if ref.kind != gm.KIND_HARNESS:
            targets, problem = self.native_targets(ref)
            if problem:
                code = "orphan-decision" if ref.kind == gm.KIND_DEC else "unresolved-id"
                self.add(_finding(code, ERROR, problem, Claim(tag, ref, UNRESOLVED)))
                return Claim(tag, ref, UNRESOLVED, (), "native", problem)
            return Claim(tag, ref, RESOLVED, targets, "native")
        cat = self.inp.catalogue
        if cat is not None and ref.name not in cat.defined:
            msg = (
                f"`{ref.name}` is not defined by the spec/plan catalogue (a dead reference: "
                "the id was removed, renamed or mistyped)"
            )
            claim = Claim(tag, ref, DEAD, (), "catalogue", msg)
            self.add(_finding("dead-id", ERROR, msg, claim))
            return claim
        for key, via in [(ref.name, "")] + [(a, f"ancestor:{a}") for a in ancestors(ref.name)]:
            refs = self.bind_native.get(key)
            from_exchange = self.exchange_targets.get(key)
            if refs is None and from_exchange is None:
                continue
            targets_list: list[Target] = []
            problems: list[str] = []
            if refs is not None:
                for r in refs:
                    t, p = self.native_targets(r)
                    targets_list.extend(t)
                    if p:
                        problems.append(p)
            elif from_exchange is not None:
                targets_list.extend(from_exchange)
            if via:  # an ancestor's binding is a decision-level claim, never a vector claim
                targets_list = [
                    Target(DEC, t.id, None, t.pin) if t.kind == VEC else t for t in targets_list
                ]
            how = (via or "binding") if refs is not None else (via or "exchange")
            if problems:
                msg = f"binding of `{key}` for `{ref.raw}`: " + "; ".join(problems)
                claim = Claim(tag, ref, UNRESOLVED, (), how, msg)
                self.add(
                    _finding(
                        "orphan-decision" if "orphan" in msg else "unresolved-id",
                        ERROR,
                        msg,
                        claim,
                    )
                )
                return claim
            return Claim(tag, ref, RESOLVED, tuple(dict.fromkeys(targets_list)), how)
        has_rr = (
            self.inp.register is not None
            or self.inp.lock is not None
            or self.inp.requirements_loaded
        )
        msg = (
            f"`{ref.name}` is a defined id with no riskrated binding (add it to [vv.bind] or "
            "the harness exchange file); it is checked for existence only"
            if cat is not None and cat.knows(ref.name)
            else f"`{ref.name}` has no riskrated binding and no spec catalogue is configured; "
            "only its shape was checked"
        )
        claim = Claim(tag, ref, UNBOUND, (), "catalogue", msg)
        self.add(_finding("unbound-id", WARN if has_rr else INFO, msg, claim))
        return claim

    # -- vectors (b) and orphans/stale (d) ----------------------------------------------------

    def check_decision_target(self, claim: Claim, target: Target) -> None:
        entry = self.entries.get(target.id)
        if entry is None:
            return
        if target.id in self.stale:
            self.add(
                _finding(
                    "stale-decision",
                    ERROR,
                    f"decision `{target.id}`: {self.stale[target.id].reason}; the claim "
                    f"`{claim.ref.raw}` cannot be trusted until the lock is regenerated and "
                    "re-reviewed",
                    claim,
                    target.id,
                )
            )
        if target.pin and not str(entry.get("source_hash", "")).startswith(target.pin):
            self.add(
                _finding(
                    "pin-mismatch",
                    ERROR,
                    f"`{claim.ref.raw}` was written against source hash {target.pin}, but the lock "
                    f"has {str(entry.get('source_hash', ''))[: len(target.pin)]}: the decision "
                    "changed after the tag was written (orphan claim)",
                    claim,
                    target.id,
                )
            )
        if target.kind != VEC:
            return
        dec = self.rr_decision(target.id)
        if dec is None or not dec.analyzable:
            self.add(
                _finding(
                    "unknown-vector",
                    ERROR,
                    f"`{claim.ref.raw}` names vector {target.vector} of `{target.id}`, but the "
                    "decision has no vector set in the lock (not analyzable)",
                    claim,
                    target.id,
                )
            )
            return
        vec = dec.vector_by_id(target.vector or "")
        if vec is None:
            ids = ", ".join(v.id for v in dec.vectors)
            self.add(
                _finding(
                    "unknown-vector",
                    ERROR,
                    f"`{claim.ref.raw}` names vector {target.vector} of `{target.id}`, which is "
                    f"not one of its required vectors ({ids}); it does not exist or is not "
                    "required",
                    claim,
                    target.id,
                )
            )
            return
        roles = []
        for p in dec.pairs:
            if p.true_vector == vec.id:
                roles.append(f"true side of {p.condition} (partner {p.false_vector})")
            if p.false_vector == vec.id:
                roles.append(f"false side of {p.condition} (partner {p.true_vector})")
        claim.note = f"{vec.id} {''.join(vec.values)}->{'T' if vec.outcome else 'F'}: " + (
            "; ".join(roles) if roles else "in no independence pair"
        )
        if vec.feasibility != "feasible":
            self.add(
                _finding(
                    "vector-not-feasible",
                    WARN,
                    f"vector {vec.id} of `{target.id}` is `{vec.feasibility}` in the lock: "
                    "a test cannot be expected to produce it"
                    + (f" ({vec.note})" if vec.note else ""),
                    claim,
                    target.id,
                )
            )

    # -- Rust row literals --------------------------------------------------------------------

    def literal_vectors(self, claims: list[Claim]) -> None:
        """`label => [bools] => expected` rows bound to a decision: consistency with the lock's
        expression, and the vector each row realises."""
        groups: dict[str, list[tuple[Claim, Target, gm.RowLiteral]]] = {}
        for c in claims:
            lit = c.tag.row
            if lit is None or c.status != RESOLVED or c.via == "exchange":
                continue
            for t in c.targets:
                if t.kind in (DEC, VEC) and t.id in self.entries and t.id not in self.stale:
                    groups.setdefault(t.id, []).append((c, t, lit))
        for did, items in sorted(groups.items()):
            dec = self.rr_decision(did)
            if dec is None or not dec.analyzable:
                continue
            rows = [(lit.values, lit.expected) for _c, _t, lit in items]
            bad = [c for c, _t, lit in items if len(lit.values) != dec.n]
            for c in bad:
                self.add(
                    _finding(
                        "row-arity-mismatch",
                        ERROR,
                        f"row `{c.tag.row.label if c.tag.row else ''}` has "
                        f"{len(c.tag.row.values) if c.tag.row else 0} value(s); decision "
                        f"`{did}` has {dec.n} condition(s)",
                        c,
                        did,
                    )
                )
            if bad:
                continue
            aligned = ex.consistent_row_alignments(dec, rows)
            if not aligned:
                first = items[0][0]
                self.add(
                    _finding(
                        "row-literal-disagrees",
                        ERROR,
                        f"the tagged `mcdc_table!` rows for `{did}` "
                        f"({', '.join(sorted({lit.label for _c, _t, lit in items}))}) disagree "
                        "with the "
                        "lock's expression under every condition order: the table's expected "
                        "outcomes are not this function",
                        first,
                        did,
                    )
                )
                continue
            perm = aligned[0]
            if perm != tuple(range(dec.n)) and len(aligned) > 1:
                self.add(
                    _finding(
                        "row-alignment-assumed",
                        INFO,
                        f"rows for `{did}` fit {len(aligned)} condition orders; the first is used "
                        "(pin the order with the harness exchange file)",
                        items[0][0],
                        did,
                    )
                )
            for c, t, lit in items:
                sel, _exc = ex.realises(dec, [lit.values[perm[i]] for i in range(dec.n)])
                if sel is None:
                    continue
                if t.kind == VEC and t.vector != sel.id:
                    self.add(
                        _finding(
                            "vector-mismatch",
                            ERROR,
                            f"row `{lit.label}` is tagged `{c.ref.raw}` but its values realise "
                            f"vector {sel.id} of `{did}`, not {t.vector}",
                            c,
                            did,
                        )
                    )
                elif t.kind == DEC:
                    derived = Target(VEC, did, sel.id, t.pin)
                    c.targets = tuple(dict.fromkeys((*c.targets, derived)))
                    c.note = (
                        c.note + "; " if c.note else ""
                    ) + f"row `{lit.label}` realises {sel.id}"

    # -- static reach (c) --------------------------------------------------------------------

    def reach_checks(self, claims: list[Claim]) -> None:
        by_lang: dict[str, int] = {}
        py_claims = []
        for c in claims:
            if c.status != RESOLVED or not c.targets:
                continue
            if c.tag.language != gm.PYTHON or c.tag.attached.kind == "row":
                by_lang[c.tag.language] = by_lang.get(c.tag.language, 0) + 1
                for t in c.targets:
                    self.res.reaches.append(
                        Reach(
                            f"{c.tag.path}::{c.tag.attached.qualname or c.tag.attached.name}",
                            t.label(),
                            CANNOT_ASSESS,
                            "static reach is only computed for Python tests"
                            if c.tag.language != gm.PYTHON
                            else "the tag is on a parametrize row, not a test function",
                        )
                    )
            else:
                py_claims.append(c)
        for lang, n in sorted(by_lang.items()):
            self.add(
                Finding(
                    "reach-not-assessed",
                    INFO,
                    f"{n} claim(s) on {lang} tests were not reach-checked: static reach is "
                    "Python only",
                    subject=lang,
                )
            )
        if not py_claims:
            return
        files = sorted({c.tag.path for c in py_claims})
        register = self.inp.register
        impl_files = sorted(
            {
                e.partition("::")[0].strip().removeprefix("./")
                for row in (register.rows if register else ())
                for e in row.implementation
            }
            | {
                str(PurePosixPath(self.s.lock_root) / str(e["path"]))
                if self.s.lock_root not in ("", ".")
                else str(e["path"])
                for e in self.entries.values()
            }
        )
        roots = self.s.source_roots or source_roots_for(self.inp.root, impl_files)
        reacher = Reacher.build(self.inp.root, roots, impl_files, files)
        for rel, msg in reacher.failures:
            self.add(Finding("reach-index-failure", WARN, f"cannot index {rel}: {msg}", rel))
        impls = reacher.impls(register.rows) if register else {}
        cache: dict[tuple[str, str], list[Link] | None] = {}
        for c in py_claims:
            att = c.tag.attached
            quals = (
                class_tests(reacher.index, c.tag.path, att.qualname)
                if att.kind == "class"
                else [att.qualname]
            )
            key = (c.tag.path, att.qualname)
            if key not in cache:
                cache[key] = reacher.links(c.tag.path, quals)
            links = cache[key]
            test = f"{c.tag.path}::{att.qualname}"
            for t in c.targets:
                verdict, detail = self._verdict(t, links, impls)
                self.res.reaches.append(Reach(test, t.label(), verdict, detail))
                self._reach_finding(c, t, verdict, detail)

    def _impl_verdict(
        self, links: list[Link], row_ids: list[str], impls: dict[str, list[ImplRef]]
    ) -> tuple[str, str]:
        best, seen = NONE, False
        for rid in row_ids:
            refs = [r for r in impls.get(rid, []) if r.mappable]
            if not refs:
                continue
            seen = True
            b = best_for_impls(links, refs)
            if b != NONE and (best == NONE or strength_at_least(b, best)):
                best = b
        if not seen:
            return CANNOT_ASSESS, "no mappable implementation reference to reach"
        return best, ""

    def _decision_verdict(self, links: list[Link], did: str) -> tuple[str, str]:
        ref = self.decision_refs.get(did)
        if ref is None:
            return CANNOT_ASSESS, "the decision is stale or not locatable in the current source"
        return best_for_decision(links, ref), ""

    def _verdict(
        self, t: Target, links: list[Link] | None, impls: dict[str, list[ImplRef]]
    ) -> tuple[str, str]:
        if links is None:
            return CANNOT_ASSESS, "the test could not be located by static analysis"
        if t.kind == ROW:
            return self._impl_verdict(links, [t.id], impls)
        if t.kind in (DEC, VEC):
            return self._decision_verdict(links, t.id)
        req = self.inp.requirements.get(t.id)
        if req is None or not (req.rows or req.decisions):
            return CANNOT_ASSESS, "the requirement lists no rows or decisions to reach"
        best, assessed = NONE, False
        v, _d = self._impl_verdict(links, list(req.rows), impls)
        if v != CANNOT_ASSESS:
            assessed = True
            best = v
        for did in req.decisions:
            dv, _dd = self._decision_verdict(links, did)
            if dv != CANNOT_ASSESS:
                assessed = True
                if dv != NONE and (best == NONE or strength_at_least(dv, best)):
                    best = dv
        if not assessed:
            return CANNOT_ASSESS, "nothing the requirement lists has a mappable implementation"
        return best, ""

    def _reach_finding(self, c: Claim, t: Target, verdict: str, detail: str) -> None:
        mode = self.s.suspect
        if verdict == CANNOT_ASSESS or mode == "off":
            return
        sev = ERROR if mode == "error" else WARN
        test = c.tag.attached.qualname
        if verdict == NONE:
            self.add(
                _finding(
                    "suspect-tag",
                    sev,
                    f"`{test}` is tagged `{c.ref.raw}` but statically reaches no implementation of "
                    f"{t.label()} (no direct call, route match, transitive call or reference). "
                    "Dynamic dispatch, autouse fixtures and mocks are not followed, so this is "
                    "a suspect, not a proof",
                    c,
                    t.label(),
                )
            )
        elif not strength_at_least(verdict, self.s.min_strength) and verdict in STRENGTHS:
            self.add(
                _finding(
                    "weak-reach",
                    sev,
                    f"`{test}` reaches {t.label()} only weakly ({verdict}; below min_strength "
                    f"{self.s.min_strength}): it names or imports the code without calling it",
                    c,
                    t.label(),
                )
            )

    # -- (d) duplicates, zero tags, scope ---------------------------------------------------

    @staticmethod
    def _test_key(c: Claim) -> tuple[str, str]:
        a = c.tag.attached
        named = c.tag.language == gm.PYTHON or (c.tag.language == gm.RUST and a.kind == "test")
        return c.tag.path, a.qualname if named and a.qualname else str(c.tag.line)

    def duplicates(self, claims: list[Claim]) -> None:
        per_test: dict[tuple[str, str, str], list[Claim]] = {}
        by_vector: dict[tuple[str, str], dict[tuple[str, str], Claim]] = {}
        for c in claims:
            for t in c.targets:
                path, tail = self._test_key(c)
                per_test.setdefault((path, tail, t.label()), []).append(c)
                if t.kind == VEC:
                    by_vector.setdefault((t.id, t.vector or ""), {}).setdefault((path, tail), c)
        for (did, vec), tests in sorted(by_vector.items()):
            if len(tests) > 1:
                names = ", ".join(f"{p}::{n}" for p, n in sorted(tests))
                self.add(
                    _finding(
                        "duplicate-vector-claim",
                        INFO,
                        f"vector {vec} of `{did}` is claimed by {len(tests)} tests ({names}); "
                        "the extra tests add no independence evidence",
                        next(iter(tests.values())),
                        did,
                    )
                )
        for (_path, test, label), cs in sorted(per_test.items()):
            raws = {c.ref.raw for c in cs}
            if len(cs) > 1 and (len(raws) > 1 or len({c.tag.line for c in cs}) > 1):
                first = cs[1]
                self.add(
                    _finding(
                        "duplicate-claim",
                        WARN,
                        f"`{test}` claims {label} more than once ("
                        f"{', '.join(sorted(raws))} on lines "
                        f"{', '.join(str(n) for n in sorted({c.tag.line for c in cs}))})",
                        first,
                        label,
                    )
                )

    def zero_tags(self, claims: list[Claim]) -> None:
        req = set(self.s.require)
        direct_rows = {t.id for c in claims for t in c.targets if t.kind == ROW}
        dec_claims: dict[str, set[str]] = {}
        req_claims = {t.id for c in claims for t in c.targets if t.kind == REQ}
        for c in claims:
            for t in c.targets:
                if t.kind in (DEC, VEC):
                    dec_claims.setdefault(t.id, set())
                    if t.kind == VEC and t.vector:
                        dec_claims[t.id].add(t.vector)
        if "rows" in req and self.inp.register is not None:
            floor = (
                self.s.require_min_score
                if self.s.require_min_score is not None
                else (self.inp.config.min_score if self.inp.config else 12)
            )
            for row in self.inp.register.rows:
                if row.score >= floor and row.id not in direct_rows:
                    self.add(
                        Finding(
                            "untagged-row",
                            ERROR,
                            f"register row {row.id} (score {row.score}) has no vv tag naming it "
                            f"(`row:{row.id}` or a binding to it)",
                            subject=row.id,
                        )
                    )
        if "decisions" in req:
            for did, entry in sorted(self.entries.items()):
                if entry.get("analyzable") and did not in self.stale and did not in dec_claims:
                    self.add(
                        Finding(
                            "untagged-decision",
                            ERROR,
                            f"decision `{did}` has no vv tag naming it",
                            subject=did,
                        )
                    )
        if "requirements" in req:
            for rid in sorted(self.inp.requirements):
                if rid not in req_claims:
                    self.add(
                        Finding(
                            "untagged-requirement",
                            ERROR,
                            f"requirement {rid} has no vv tag naming it (`req:{rid}`)",
                            subject=rid,
                        )
                    )
        for did, claimed in sorted(dec_claims.items()):
            dec = self.rr_decision(did)
            if dec is None or not dec.analyzable or did in self.stale or not claimed:
                continue
            unclaimed = [v.id for v in dec.vectors if v.id not in claimed]
            if unclaimed:
                self.add(
                    Finding(
                        "unclaimed-vector",
                        ERROR if "vectors" in req else INFO,
                        f"decision `{did}`: required vector(s) {', '.join(unclaimed)} of "
                        f"{len(dec.vectors)} have no vector-level tag",
                        subject=did,
                    )
                )
            for p in dec.pairs:
                a, b = p.true_vector in claimed, p.false_vector in claimed
                if a != b:
                    self.add(
                        Finding(
                            "pair-half-claimed",
                            WARN,
                            f"decision `{did}`, condition {p.condition}: only "
                            f"{p.true_vector if a else p.false_vector} of the independence pair "
                            f"({p.true_vector}, {p.false_vector}) has a tag",
                            subject=did,
                        )
                    )
        if "vectors" in req:
            for did, entry in sorted(self.entries.items()):
                if entry.get("analyzable") and did not in self.stale and did not in dec_claims:
                    dec = self.rr_decision(did)
                    if dec is not None and dec.vectors:
                        self.add(
                            Finding(
                                "unclaimed-vector",
                                ERROR,
                                f"decision `{did}`: none of its {len(dec.vectors)} required "
                                "vector(s) has a vector-level tag",
                                subject=did,
                            )
                        )

    def scope_checks(self, claims: list[Claim]) -> None:
        cat = self.inp.catalogue
        if cat is None:
            return
        for bad in cat.bad_plan_ids:
            self.add(
                Finding(
                    "bad-plan-id",
                    ERROR,
                    f"plan id `{bad}` has no defined parent in the spec",
                    subject=bad,
                )
            )
        tagged = {c.ref.name for c in claims if c.ref.kind == gm.KIND_HARNESS and c.status != DEAD}
        report = check_ids(set(cat.defined), set(cat.scope), tagged)
        for ident in sorted(report.uncovered):
            self.add(
                Finding("uncovered-id", ERROR, f"in-scope id `{ident}` has no tag", subject=ident)
            )
        for ident in sorted(report.unknown_scope):
            self.add(
                Finding(
                    "unknown-scope-id",
                    ERROR,
                    f"scope entry `{ident}` is not a defined id (typo in the scope file)",
                    subject=ident,
                )
            )
        self.res.summary["covered_ids"] = len(covered(tagged))


def run_check(inputs: Inputs) -> CheckResult:
    run = _Run(inputs)
    run.scan()
    run.load_decision_state()
    run.load_exchange()
    claims: list[Claim] = []
    for tag in run.tags:
        for ref in tag.refs:
            claims.append(run.resolve(tag, ref))
    run.res.claims = claims
    for c in claims:
        if c.status == RESOLVED:
            for t in c.targets:
                if t.kind in (DEC, VEC):
                    run.check_decision_target(c, t)
    run.literal_vectors(claims)
    if inputs.reach:
        run.reach_checks(claims)
    run.duplicates(claims)
    run.zero_tags(claims)
    run.scope_checks(claims)
    unresolved = [c for c in claims if c.status == UNBOUND and inputs.catalogue is None]
    if unresolved:
        run.add(
            Finding(
                "harness-ids-unchecked",
                WARN,
                f"{len(unresolved)} harness id(s) were not resolved against anything: no spec "
                "catalogue ([vv].spec / plan_ids) is configured and the ids have no binding, so a "
                "mistyped or invented id passes. Configure [vv].spec (and plan_ids/scope) to "
                "check that the ids exist",
                subject=unresolved[0].ref.raw,
            )
        )
    res = run.res
    res.findings.sort(key=lambda f: f.sort_key())
    status: dict[str, int] = {}
    for c in claims:
        status[c.status] = status.get(c.status, 0) + 1
    verdicts: dict[str, int] = {}
    for r in res.reaches:
        verdicts[r.verdict] = verdicts.get(r.verdict, 0) + 1
    res.summary.update(
        {
            "claims_by_status": dict(sorted(status.items())),
            "reach_verdicts": dict(sorted(verdicts.items())),
            "lock_decisions": len(run.entries),
            "stale_decisions": len(run.stale),
            "harness_decisions": len(run.comparisons),
        }
    )
    return res


def failed(result: CheckResult, fail_on: str) -> bool:
    if result.count(ERROR):
        return True
    return fail_on == "warn" and result.count(WARN) > 0


__all__ = ["Inputs", "load_inputs", "run_check", "failed"]
