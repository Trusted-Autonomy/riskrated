"""Rules about PKCE and the `state` value in the OAuth authorization code flow.

`asvsepkce.pkce-enforced-in-config` and `-in-source` read named settings with literal values: a
switch that makes PKCE optional (`require_pkce: false`, `pkce: {required: false}`) and a challenge
method list that allows `plain`. `asvsepkce.hand-built-request-has-pkce-or-state` reads source for
an authorization request written as a URL string and checks that the same file mentions a state
value or a PKCE challenge. A client that uses an OAuth library is not seen by the last rule:
the library decides, and the rule reports `unavailable` for a project that builds no such URL.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from ..monitorkit import Finding, NotApplicable, Rule, Scan
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_e import Setting, code_words
from ._asvse import is_false, pair, words

_REQUIRE_KEYS = frozenset(
    {
        "requirepkce",
        "pkcerequired",
        "enforcepkce",
        "pkceenforced",
        "forcepkce",
        "pkcemandatory",
        "usepkce",
        "pkceenabled",
        "enablepkce",
        "pkce",
    }
)
_PKCE_SUB = frozenset({"required", "enabled", "enforce", "enforced", "mandatory"})
_METHOD_KEYS = frozenset(
    {
        "codechallengemethod",
        "codechallengemethods",
        "codechallengemethodssupported",
        "pkcemethod",
        "pkcemethods",
        "pkcechallengemethod",
    }
)
_PLAIN_URL = re.compile(r"code_challenge_method=plain\b")


def _pkce(s: Setting, scan: Scan) -> tuple[bool, str | None]:
    sub = len(s.path) > 1 and s.path[-2] == "pkce" and s.name in _PKCE_SUB
    if s.name in _REQUIRE_KEYS or sub:
        bad = any(is_false(v) for v in s.values)
        return True, (f"{s.name} is off: PKCE is optional" if bad else None)
    sub_method = len(s.path) > 1 and s.path[-2] == "pkce" and s.name in ("method", "methods")
    if s.name in _METHOD_KEYS or sub_method:
        if "plain" in words(s.values):
            return True, f"{s.name} allows the plain challenge method"
        return True, None
    return False, None


def _pkce_text(text: str) -> str | None:
    if _PLAIN_URL.search(text):
        return "a request or metadata string selects code_challenge_method=plain"
    return None


_AUTH_URL = re.compile(r"response_type=code\b")
_MENTION = re.compile(r"code_challenge|pkce|(?<![a-z0-9])state(?![a-z0-9])")


def _hand_built(scan: Scan) -> Iterable[Finding]:
    from ..monitorkit.x_e import strings

    seen = False
    for f in scan.files:
        lines = [line for line, text in strings(f) if _AUTH_URL.search(text)]
        if not lines:
            continue
        seen = True
        if not _MENTION.search(code_words(f)):
            yield Finding(
                f.path,
                min(lines),
                "an authorization request is written as a URL string, and the file mentions "
                "neither a state value nor a PKCE code_challenge",
            )
    if not seen:
        raise NotApplicable("no authorization request written as a URL string was found")


RULES: tuple[Rule, ...] = (
    *pair(
        "asvsepkce",
        "pkce-enforced",
        "PKCE is not switched off or weakened to the plain method",
        _pkce,
        "no PKCE setting was found",
        "Reads named settings with literal values: a require/enforce switch for PKCE and the "
        "challenge methods a server accepts or a client uses, and strings naming "
        "code_challenge_method=plain. A requirement written as code (for example a function "
        "returning false), a library default or a value held in a variable is not seen. It does "
        "not check that the server validates the code_verifier.",
        "Require PKCE for the code grant and allow only the S256 challenge method.",
        string_judge=_pkce_text,
    ),
    Rule(
        id="asvsepkce.hand-built-request-has-pkce-or-state",
        title="An authorization request written as a URL string comes with a state or PKCE value",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_hand_built,
        blind_spots=(
            "Finds only authorization requests written as a URL string containing "
            "response_type=code, and then only checks that the same file mentions state or "
            "code_challenge; a client that uses an OAuth library, or builds the URL in a "
            "different file than it sets state in, is not judged. It does not check that the "
            "state is random or compared when the response returns."
        ),
        remedy="Send a random state, or a PKCE code_challenge, with every authorization request.",
    ),
)
