"""The question texts, their schemas and the context builder. One module on purpose.

Changing any question text or option, or the shape of the context, must change
`QUESTION_SET_VERSION`: a stored answer is only reused under the version that produced it, and a
change of version is visible in the sidecar and in `rr review show`.

The questions are narrow and asked separately; a deterministic combiner (`combine.py`) joins the
answers. Each one is a yes/no or a choice from a fixed set (`Score` schemas are not used).
"""

from __future__ import annotations

from dataclasses import dataclass

QUESTION_SET_VERSION = "1"

ASSERTION_OPTIONS = ("asserts_outcome", "asserts_weak", "no_meaningful_assertion")

TRUNCATION_MARKER = (
    "\n# [TRUNCATED by riskrated: {shown} of {total} characters of the test shown]\n"
)
_FIELD_MARKER = "[truncated]"
_MAX_IMPLEMENTATION_PATHS = 20


@dataclass(frozen=True)
class Schema:
    """What a valid answer looks like. `kind` is "bool" or "choice" (then `options` is set)."""

    id: str
    kind: str
    options: tuple[str, ...] = ()


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    schema: Schema


QUESTIONS: tuple[Question, ...] = (
    Question(
        "relevance",
        "Does this test exercise the behaviour that the risk describes?",
        Schema("relevance", "bool"),
    ),
    Question(
        "assertion_strength",
        "What does this test's assertions establish about the behaviour?",
        Schema("assertion_strength", "choice", ASSERTION_OPTIONS),
    ),
    Question(
        "would_catch",
        "If the protective behaviour described by the risk were removed or broken, "
        "would this test fail?",
        Schema("would_catch", "bool"),
    ),
)


@dataclass(frozen=True)
class BuiltContext:
    text: str
    truncated: bool
    test_chars_total: int
    test_chars_shown: int


def _clip(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    keep = max(limit - len(_FIELD_MARKER) - 1, 0)
    return text[:keep] + " " + _FIELD_MARKER, True


def build_context(
    *,
    row_id: str,
    description: str,
    mitigations: tuple[str, ...],
    test_source: str,
    implementation_paths: tuple[str, ...],
    max_chars: int,
) -> BuiltContext:
    """The only text sent to a backend: row id, description, mitigation text, the test source
    and the implementation file paths (never their bodies). At most `max_chars` long; when the
    test source is cut, an explicit marker says so and `truncated` is set."""
    field_cap = max(max_chars // 5, 80)
    desc, desc_cut = _clip(description.strip() or "(none)", field_cap)
    mitig, mit_cut = _clip("; ".join(m.strip() for m in mitigations) or "(none)", field_cap)
    paths = sorted({p.partition("::")[0] for p in implementation_paths})
    shown_paths = paths[:_MAX_IMPLEMENTATION_PATHS]
    path_text = ", ".join(shown_paths) or "(none)"
    if len(paths) > len(shown_paths):
        path_text += f", ... (+{len(paths) - len(shown_paths)} more)"
    path_text, path_cut = _clip(path_text, field_cap)
    head = (
        f"RISK ROW: {row_id}\n"
        f"RISK DESCRIPTION: {desc}\n"
        f"RISK MITIGATION: {mitig}\n"
        f"IMPLEMENTATION FILES (paths only): {path_text}\n"
        f"TEST SOURCE:\n"
    )
    room = max_chars - len(head)
    total = len(test_source)
    if total <= room:
        return BuiltContext(head + test_source, desc_cut or mit_cut or path_cut, total, total)
    marker_len = len(TRUNCATION_MARKER.format(shown=room, total=total))
    shown = max(room - marker_len, 0)
    marker = TRUNCATION_MARKER.format(shown=shown, total=total)
    return BuiltContext(head + test_source[:shown] + marker, True, total, shown)
