"""Fixtures: a project whose cited tests are crafted for `rr review` (fixture backend)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.review import cli as review_cli
from riskrated.review.backend import FixtureAnswer, FixtureBackend

from ..conftest import MakeProject, good_row

LEDGER_PY = (
    "def transfer(a, b):\n    if a < 0:\n        raise ValueError('negative')\n    return a + b\n"
)

TESTS_PY = '''\
import pytest
from ledger import transfer


def test_alpha():
    assert transfer(1, 2) == 3


def test_no_assert():
    transfer(1, 2)


def test_weak():
    assert True
    assert transfer(1, 2) is not None


def test_raises():
    with pytest.raises(ValueError):
        transfer(-1, 2)


@pytest.mark.parametrize("n", [1, 2])
def test_param(n):
    assert transfer(n, n) == 2 * n


class TestGroup:
    def test_member(self):
        assert transfer(2, 2) == 4
'''

OTHER_TESTS_PY = "def test_nothing():\n    assert 1 + 1 == 2\n"

REVIEW_TABLE = '\n[review]\nbackend = "fixture"\nmodel_label = "unit"\n'

IMPL = "app/src/ledger.py::transfer"


def tid(name: str) -> str:
    return f"pytest:app/tests/{name}"


def review_row(*tests: str, **over: Any) -> dict[str, Any]:
    row = good_row(
        description="A transfer must reject a negative amount.",
        mitigations=["transfer validates its input"],
        implementation=[IMPL],
        covering_tests=list(tests),
    )
    row.update(over)
    return row


@pytest.fixture
def review_project(make_project: MakeProject) -> Callable[..., Path]:
    def make(
        rows: list[dict[str, Any]] | None = None, *, extra: str = REVIEW_TABLE,
        tests_py: str = TESTS_PY,
    ) -> Path:
        cfg = make_project(rows or [review_row(tid("test_x.py::test_alpha"))], extra=extra)
        app = cfg.parent / "app"
        (app / "src").mkdir(exist_ok=True)
        (app / "src" / "ledger.py").write_text(LEDGER_PY)
        (app / "conftest.py").write_text(
            "import sys\nfrom pathlib import Path\n"
            "sys.path.insert(0, str(Path(__file__).parent / 'src'))\n"
        )
        (app / "tests" / "test_x.py").write_text(tests_py)
        (app / "tests" / "test_other.py").write_text(OTHER_TESTS_PY)
        return cfg

    return make


class Spy(FixtureBackend):
    """A fixture backend that records the context of every ask."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.contexts: list[str] = []

    def ask(self, question: str, context: str, schema: Any) -> Any:
        self.contexts.append(context)
        return super().ask(question, context, schema)


@pytest.fixture
def spy(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Spy]:
    def install(**kwargs: Any) -> Spy:
        backend = Spy(**kwargs)
        monkeypatch.setattr(review_cli, "build_backend", lambda *a, **k: backend)
        return backend

    return install


def answers(
    relevance: bool, strength: str, catch: bool, conf: float = 0.9
) -> dict[str, FixtureAnswer]:
    return {
        "relevance": FixtureAnswer(relevance, conf),
        "assertion_strength": FixtureAnswer(strength, conf),
        "would_catch": FixtureAnswer(catch, conf),
    }
