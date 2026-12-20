"""The sitecustomize isolation finding names the file and the exact line that allows it."""

from __future__ import annotations

import tomllib

from riskrated.tracing import evidence as ev
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.langs.python import TRACER

PATH = "/usr/lib/python3.12/sitecustomize.py"


def _traced(customize: dict[str, str]) -> ev.RunData:
    return ev.RunData(role="traced", customize=customize)


def test_a_loaded_sitecustomize_is_refused_with_the_fix() -> None:
    (finding,) = TRACER.isolation_findings(_traced({"sitecustomize": PATH}), TraceSettings())
    assert PATH in finding
    assert "[tracing]" in finding
    # the quoted line is valid TOML and allows exactly this file
    snippet = finding[finding.rindex("[tracing]"):]
    assert tomllib.loads(snippet)["tracing"]["allowed_sitecustomize"] == [PATH]
    assert "--python" in finding


def test_an_allowed_sitecustomize_passes() -> None:
    settings = TraceSettings(allowed_sitecustomize=(PATH,))
    assert TRACER.isolation_findings(_traced({"sitecustomize": PATH}), settings) == []


def test_another_file_is_still_refused_when_one_is_allowed() -> None:
    settings = TraceSettings(allowed_sitecustomize=(PATH,))
    other = {"usercustomize": "/home/u/usercustomize.py"}
    (finding,) = TRACER.isolation_findings(_traced(other), settings)
    assert "usercustomize" in finding
    assert "/home/u/usercustomize.py" in finding
