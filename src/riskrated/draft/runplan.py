"""Plan a drafting run: cut the code into slices, pack them into requests, decide what fits.

`plan_run` is the one planner. `rr draft plan`, `rr draft run --dry-run` and `rr draft run` all
call it, so what the plan says is what the run does: the same requests, in the same order, with the
same slices. Nothing here calls a model.

The steps, per component:

1. Every allowed non-test file is cut into slices (`segments.py`).
2. Files are ordered: files with decisions first, then files whose names mark security-relevant
   code, then by path.
3. Slices are packed into requests of at most `max_input_chars` of source. The slices of one file
   stay together when they fit one request, in file order. A file too big for one request is split
   across requests, and its slices that hold decisions go first.

Then the limits apply across the whole run: `max_chunks` caps the requests per component, and
`max_total_chars` caps the characters sent. Requests are taken in priority order (those with
decisions, then those with security-named files, then the rest, earliest first) and a request that
does not fit is cut. Everything cut, and every slice too big to send at all, is kept in the plan so
the coverage ledger can list it. Nothing is dropped without a record.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.draft_limits import DraftLimits
from riskrated.llm.egress import withheld_reason

from .model import DraftError, Facts, IdentifyRequest
from .prompts import fixed_chars, identify_task
from .segments import SegmentedFile, Slice, file_block_chars, segment_file

DEFAULT_MAX_INPUT_CHARS = 60_000
DEFAULT_MAX_REQUESTS = 1000
DEFAULT_MAX_TOTAL_CHARS = 1_200_000  # 20 requests of 60,000: what a run without --all reads
DEFAULT_MAX_CHUNKS = 3
CHARS_PER_TOKEN = 4  # a rough rule for English and code; a count, not a measurement

# File-name words that mark code a security review reads first when a component must be split.
SENSITIVE_WORDS = (
    "auth", "token", "secret", "cred", "vault", "policy", "sandbox", "egress", "path_safety",
    "verify", "encrypt", "crypt", "redact", "gate", "permission", "capab", "audit", "session",
    "login", "password", "sign", "proxy", "mediat", "approv", "engine", "enforce", "guard",
    "access", "confine", "isolat", "boundary", "validate", "custody", "tls", "cert",
)

Allowed = Callable[[str], tuple[bool, str]]

# Why a request, a slice or a file was not read (the coverage ledger uses these words).
REASON_BUDGET = "budget"
REASON_MAX_CHUNKS = "max-chunks"
REASON_TOO_LARGE = "too-large"
REASON_NOT_ALLOWED = "not-allowed"  # the path rules (built-in, `deny_paths`, no `allow_paths`)
REASON_SECRET_CONTENT = "secret-content"  # the content gate: a key block, or mostly secrets


def _sensitive_hits(path: str) -> int:
    name = path.rsplit("/", 1)[-1].lower()  # the file name only: a directory name says nothing
    return sum(1 for w in SENSITIVE_WORDS if w in name)


def order_files(facts: Facts, paths: Sequence[str]) -> list[str]:
    """Files with decisions first, then those whose names mark security-relevant code, then by
    path: the most informative code survives the budget and comes in the earliest request."""

    def key(p: str) -> tuple[int, int, str]:
        fact = facts.file(p)
        return (-(fact.decisions if fact else 0), -_sensitive_hits(p), p)

    return sorted(paths, key=key)


# ---------------------------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ResolvedLimits:
    """The limits a run uses. None for `max_total_chars` or `max_chunks` means no limit."""

    max_input_chars: int
    max_requests: int
    max_total_chars: int | None
    max_chunks: int | None
    take_all: bool
    usd_per_mtok_in: float | None = None
    usd_per_mtok_out: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "all": self.take_all,
            "max_input_chars": self.max_input_chars,
            "max_requests": self.max_requests,
            "max_total_chars": self.max_total_chars,
            "max_chunks": self.max_chunks,
            "usd_per_mtok_in": self.usd_per_mtok_in,
            "usd_per_mtok_out": self.usd_per_mtok_out,
        }


def resolve_limits(
    config: DraftLimits, *, llm_max_input_chars: int | None = None,
    max_input_chars: int | None = None, max_requests: int | None = None,
    max_total_chars: int | None = None, max_chunks: int | None = None, take_all: bool = False,
) -> ResolvedLimits:
    """Flag, then `[draft]`, then the default. `max_input_chars` also falls back to `[llm]`. Under
    `--all` the total and per-component limits default to none; a value given on purpose (flag or
    `[draft]`) still applies."""
    chars = max_input_chars or config.max_input_chars or llm_max_input_chars
    total = max_total_chars or config.max_total_chars
    chunks = max_chunks or config.max_chunks
    return ResolvedLimits(
        max_input_chars=chars or DEFAULT_MAX_INPUT_CHARS,
        max_requests=max_requests or config.max_requests or DEFAULT_MAX_REQUESTS,
        max_total_chars=total if total or take_all else DEFAULT_MAX_TOTAL_CHARS,
        max_chunks=chunks if chunks or take_all else DEFAULT_MAX_CHUNKS,
        take_all=take_all,
        usd_per_mtok_in=config.usd_per_mtok_in,
        usd_per_mtok_out=config.usd_per_mtok_out,
    )


def estimate_tokens(chars: int) -> int:
    return -(-chars // CHARS_PER_TOKEN)


# ---------------------------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class PlannedRequest:
    component: str
    index: int  # 1-based within the component
    slices: tuple[Slice, ...]
    source_chars: int  # the `<source>` blocks
    chars: int  # source plus the fixed part of the request (not the earlier titles)
    rank: int  # 0: holds decisions, 1: holds a security-named file, 2: the rest
    key: str  # identifies the request across runs: the same slices of the same files

    @property
    def label(self) -> str:
        return f"identify:{self.component}" + (f"#{self.index}" if self.index > 1 else "")

    @property
    def files(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(s.path for s in self.slices))


@dataclass
class RunPlan:
    limits: ResolvedLimits
    components: tuple[str, ...]  # the components planned, in order
    segmented: dict[str, SegmentedFile] = field(default_factory=dict)
    # path -> (reason, detail) for files that were not read at all (`not-allowed`, `secret-content`)
    unread_files: dict[str, tuple[str, str]] = field(default_factory=dict)
    candidates: tuple[PlannedRequest, ...] = ()  # every request before any limit applied
    selected: tuple[PlannedRequest, ...] = ()  # what the run sends, in run order
    cut: dict[str, str] = field(default_factory=dict)  # request key -> reason it was left out
    too_large: tuple[Slice, ...] = ()  # slices that cannot fit one request on their own
    reasons: dict[str, str] = field(default_factory=dict)  # slice key -> why it is not sent
    seconds: float = 0.0

    @property
    def planned_chars(self) -> int:
        return sum(r.chars for r in self.selected)

    @property
    def over_request_cap(self) -> bool:
        return len(self.selected) > self.limits.max_requests

    def requests_of(self, component: str) -> list[PlannedRequest]:
        return [r for r in self.selected if r.component == component]

    def slice_reason(self, s: Slice) -> str | None:
        """None when the slice is in a selected request, else why it is not."""
        return self.reasons.get(s.key)


# ---------------------------------------------------------------------------------------------
# Segmenting and packing
# ---------------------------------------------------------------------------------------------


def segment_paths(
    facts: Facts, root: Path, paths: Sequence[str], *, allowed: Allowed, max_input_chars: int,
) -> tuple[dict[str, SegmentedFile], dict[str, tuple[str, str]]]:
    """Read and cut each path. Returns the segmented files and, for those not read, a
    (reason, detail) per path. Runs in the calling thread: the parsers are shared objects."""
    segmented: dict[str, SegmentedFile] = {}
    unread: dict[str, tuple[str, str]] = {}
    for path in paths:
        fact = facts.file(path)
        if fact is None:
            unread[path] = ("not-in-facts", "not in the facts")
            continue
        ok, why = allowed(path)
        if not ok:
            unread[path] = (REASON_NOT_ALLOWED, why)
            continue
        try:
            raw = (root / path).read_bytes()
        except OSError as exc:
            raise DraftError(f"{path}: cannot be read ({exc.strerror or exc})") from exc
        if hashlib.sha256(raw).hexdigest() != fact.sha256:
            raise DraftError(
                f"{path} changed since the facts were built; rebuild them (rr draft facts)"
            )
        withheld = withheld_reason(raw.decode("utf-8", errors="replace"))
        if withheld is not None:
            unread[path] = (REASON_SECRET_CONTENT, withheld)
            continue
        segmented[path] = segment_file(
            path, fact.language, raw, max_input_chars=max_input_chars,
            decision_lines=fact.decision_lines,
        )
    return segmented, unread


def _rank(slices: Sequence[Slice]) -> int:
    if any(s.decisions for s in slices):
        return 0
    if any(_sensitive_hits(s.path) for s in slices):
        return 1
    return 2


def _request_key(component: str, slices: Sequence[Slice]) -> str:
    parts = [component, *(f"{s.key}@{s.sha256[:16]}" for s in slices)]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:20]


def pack_component(
    component: str, files: Sequence[SegmentedFile], *, budget: int, overhead: int,
) -> tuple[list[PlannedRequest], list[Slice]]:
    """Pack the (already ordered) files into requests of at most `budget` source characters.
    Returns the requests and the slices too big for any request."""
    groups_of: list[list[list[Any]]] = []  # requests, each a list of [SegmentedFile, [Slice]]
    current: list[list[Any]] = []
    used = 0
    too_large: list[Slice] = []

    def flush() -> None:
        nonlocal current, used
        if current:
            groups_of.append(current)
        current, used = [], 0

    for sf in files:
        slices = list(sf.slices)
        if not slices:
            continue
        whole = file_block_chars(sf, slices)
        sep = 2 if current else 0
        if used + sep + whole <= budget:
            current.append([sf, slices])
            used += sep + whole
            continue
        if whole <= budget:
            flush()
            current, used = [[sf, slices]], whole
            continue
        # A file too big for one request: its decision slices first, the rest in file order.
        group: list[Any] | None = None
        for s in sorted(slices, key=lambda x: (0 if x.decisions else 1, x.start)):
            single = file_block_chars(sf, [s])
            if single > budget:
                too_large.append(s)
                continue
            if group is not None:
                delta = file_block_chars(sf, [*group[1], s]) - file_block_chars(sf, group[1])
                if used + delta <= budget:
                    group[1].append(s)
                    used += delta
                    continue
            sep = 2 if current else 0
            if used + sep + single > budget:
                flush()
                sep = 0
            group = [sf, [s]]
            current.append(group)
            used += sep + single
    flush()

    requests: list[PlannedRequest] = []
    floor = 0
    for number, req in enumerate(groups_of, 1):
        chosen: list[Slice] = []
        source = 0
        for sf, group_slices in req:
            group_slices.sort(key=lambda x: x.start)
            chosen.extend(group_slices)
            source += file_block_chars(sf, group_slices)
        source += 2 * (len(req) - 1)
        floor = max(floor, _rank(chosen))  # a later request is never ranked above an earlier one
        requests.append(
            PlannedRequest(
                component=component, index=number, slices=tuple(chosen), source_chars=source,
                chars=overhead + source, rank=floor, key=_request_key(component, chosen),
            )
        )
    return requests, too_large


def select_requests(
    candidates: Sequence[PlannedRequest], limits: ResolvedLimits
) -> tuple[list[PlannedRequest], dict[str, str]]:
    """Apply `max_chunks`, then `max_total_chars` in priority order. Returns the requests to send,
    in run order, and the reason for each one left out."""
    cut: dict[str, str] = {}
    eligible: list[PlannedRequest] = []
    for r in candidates:
        if limits.max_chunks is not None and r.index > limits.max_chunks:
            cut[r.key] = REASON_MAX_CHUNKS
        else:
            eligible.append(r)
    total = 0
    chosen: list[PlannedRequest] = []
    for r in sorted(eligible, key=lambda x: (x.rank, x.index, x.component)):
        if limits.max_total_chars is not None and total + r.chars > limits.max_total_chars:
            cut[r.key] = REASON_BUDGET
            continue
        total += r.chars
        chosen.append(r)
    chosen.sort(key=lambda x: (x.component, x.index))
    return chosen, cut


def plan_run(
    facts: Facts, root: Path, *, components: Sequence[str], clause_keys: Sequence[str],
    allowed: Allowed, limits: ResolvedLimits, clock: Callable[[], float] | None = None,
) -> RunPlan:
    """Segment, pack and select. `components` are names that exist in the facts."""
    import time

    now = clock or time.monotonic
    started = now()
    plan = RunPlan(limits=limits, components=tuple(components))
    candidates: list[PlannedRequest] = []
    too_large: list[Slice] = []
    for name in components:
        component = facts.component(name)
        if component is None:
            raise DraftError(f"no component {name!r} in the facts")
        segmented, unread = segment_paths(
            facts, root, component.files, allowed=allowed, max_input_chars=limits.max_input_chars
        )
        plan.segmented.update(segmented)
        plan.unread_files.update(unread)
        ordered = [segmented[p] for p in order_files(facts, list(segmented))]
        overhead = fixed_chars(
            facts, identify_task(facts, IdentifyRequest(name, tuple(clause_keys)))
        )
        requests, big = pack_component(
            name, ordered, budget=limits.max_input_chars, overhead=overhead
        )
        candidates.extend(requests)
        too_large.extend(big)
    plan.candidates = tuple(candidates)
    plan.too_large = tuple(too_large)
    chosen, cut = select_requests(candidates, limits)
    plan.selected = tuple(chosen)
    plan.cut = cut
    for r in candidates:
        if r.key in cut:
            for s in r.slices:
                plan.reasons[s.key] = cut[r.key]
    for s in too_large:
        plan.reasons[s.key] = REASON_TOO_LARGE
    plan.seconds = now() - started
    return plan


def identify_requests(
    plan: RunPlan, component: str, clause_keys: Sequence[str]
) -> list[IdentifyRequest]:
    """The model requests for one component, in order. Later ones get their `already` titles from
    the run."""
    return [
        IdentifyRequest(component, tuple(clause_keys), slices=r.slices, chunk=r.index)
        for r in plan.requests_of(component)
    ]
