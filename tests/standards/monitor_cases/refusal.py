"""Cases for `refusal.hostile-input-refused` (a `test` rule; no standard clause uses it yet)."""

from __future__ import annotations

from . import Case

ARGS = {"target": "render", "input": "../"}

REFUSED = Case(
    args=ARGS,
    violating=(
        (
            {"tests/test_render.py": 'def test_x():\n    assert render("../etc") == ""\n'},
            "none expects an exception",
        ),
        (
            {"tests/test_render.py": 'def test_x():\n    assert render("fine") == "ok"\n'},
            "no test sends",
        ),
        (
            {"tests/render.test.js": 'test("x", () => { expect(render("../etc")).toBe(""); });\n'},
            "none expects an exception",
        ),
        (
            {
                "src/render.py": "def render(x):\n    return x\n",
                "tests/test_other.py": "def test_y():\n    assert 1\n",
            },
            "no test sends",
        ),
    ),
    clean=(
        {
            "tests/test_render.py": (
                "import pytest\n\n\ndef test_x():\n    with pytest.raises(ValueError):\n"
                '        render("../etc")\n'
            )
        },
        {
            "tests/test_render.py": (
                "import pytest\n\n\n"
                '@pytest.mark.parametrize("name", ["ok", "../etc"])\n'
                "def test_x(name):\n    if name == 'ok':\n        return\n"
                "    with pytest.raises(ValueError):\n        render(name)\n"
            )
        },
        {
            "tests/render.test.js": (
                'test("x", () => { expect(() => render("../etc")).toThrow(); });\n'
            )
        },
        {
            "tests/render.test.ts": (
                'import assert from "node:assert";\n'
                'test("x", () => { assert.throws(() => render("../etc")); });\n'
            )
        },
        {
            "tests/test_render.py": (
                "import pytest\n\n\ndef test_x():\n"
                '    pytest.raises(ValueError, render, "../etc")\n'
            )
        },
    ),
    unsupported={
        "render_test.go": 'package main\n\nfunc TestRender(t *testing.T) { render("../etc") }\n'
    },
    masked=(
        (
            {
                "tests/test_render.py": (
                    '# render("../etc") must raise\n'
                    "import pytest\n\n\ndef test_x():\n"
                    '    """render("../etc") raises."""\n'
                    "    with pytest.raises(ValueError):\n"
                    '        render("fine")\n'
                )
            },
            "finding",
        ),
        (
            {
                "tests/render.test.js": (
                    '// expect(() => render("../etc")).toThrow()\n'
                    'test("x", () => { expect(render("fine")).toBe("ok"); });\n'
                )
            },
            "finding",
        ),
    ),
)

CASES = {"refusal.hostile-input-refused": REFUSED}
