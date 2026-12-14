"""The transport under register drafting: one structured completion call.

`complete(messages, response_schema) -> Completion` is deliberately the narrowest thing every
model host can do: take chat messages, return a JSON object. The job-shaped API that people use
is `riskrated.draft.model` (`identify_risks`, `enrich_unrated`); this is only what carries it.

Nothing returned here is trusted. The caller validates the JSON against the schema AND against the
code (`riskrated.draft.validate`). Gate modules never import this package (a test enforces it).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from riskrated.errors import RiskratedError


class ProviderError(RiskratedError):
    """The model host could not be reached or answered with something unusable."""


@dataclass(frozen=True)
class Message:
    role: str  # "system" | "user"
    content: str


@dataclass(frozen=True)
class Completion:
    data: Any  # the parsed JSON the model returned (not yet validated)
    model_id: str  # the model the host says answered; "unknown" if it did not say
    provider: str
    raw_text: str = ""  # the host's text, for the audit log
    usage: dict[str, Any] = field(default_factory=dict)  # token counts or cost, if reported


class Provider(Protocol):
    name: str

    def complete(
        self, messages: Sequence[Message], response_schema: dict[str, Any], *, schema_name: str,
        request_sha256: str,
    ) -> Completion:
        """Send `messages`, ask for JSON matching `response_schema`, return it parsed.

        Raises `ProviderError` for any failure (network, status, unparseable output, no recorded
        response). Never returns partial or repaired JSON. `request_sha256` identifies the request
        (the file provider looks recordings up by it); network providers ignore it."""
        ...
