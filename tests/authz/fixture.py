"""A small service-shaped project: a package with an authorization function of three
conditions, a route function marked `# rr: authz`, tests that DECLARE vectors, a register with
SEC rows. Tests copy it into a tempdir and vary the pieces."""

from __future__ import annotations

from pathlib import Path

AUTHZ_PY = """\
def can_access(user_ok, owner, admin):
    if user_ok and (owner or admin):
        return True
    return False


def unrelated(a, b):
    if a and b:
        return 1
    return 0
"""

ROUTES_PY = """\
# rr: authz
def delete_account(session, target):
    if session.active and session.account == target.account:
        return "deleted"
    return "denied"
"""

# declares v1, v3, v4 of can_access but not v2: condition C has no independence pair
TESTS_PARTIAL = """\
# vv: dec:authz.py::can_access::1#v1
def test_owner_allowed():
    assert True


# vv: dec:authz.py::can_access::1#v3
def test_neither_owner_nor_admin_denied():
    assert True


# vv: dec:authz.py::can_access::1#v4
def test_anonymous_denied():
    assert True
"""

TESTS_FULL = (
    TESTS_PARTIAL
    + """

# vv: dec:authz.py::can_access::1#v2
def test_admin_allowed():
    assert True
"""
)

ROUTE_TESTS = '''\
def test_delete_account_requires_owner():
    """rr authz: routes/accounts.py::delete_account

    T,T  active session of the owner     accept  test_delete_ok
    T,F  other account's resource        refuse  ...[other-account]
    F,U  inactive session                refuse  test_delete_inactive
    """


def test_delete_ok():
    assert True


def test_delete_inactive():
    assert True
'''

REGISTER = """\
- id: SEC-01
  domain: SEC
  architecture: "Authorization"
  implementation: ["src/app/authz.py::can_access", "src/app/routes/accounts.py::delete_account"]
  description: Object-level authorization
  likelihood: 4
  impact: 5
  score: 20
  mitigations: ["authz checks"]
  covering_tests: []
  status: partial
"""

CONFIG = """\
schema_version = 1

[project]
name = "Demo"

[register]
path = "register.yaml"
format = "legacy-v0"

[authz]
source_root = "src/app"
tests = ["tests"]
decision_globs = ["*/authz.py:can_access*"]
marker = true
{extra}
"""


def write_project(
    root: Path,
    *,
    tests: str = TESTS_PARTIAL,
    route_tests: str | None = None,
    extra: str = "",
    config: str | None = None,
) -> Path:
    files = {
        "src/app/__init__.py": "",
        "src/app/authz.py": AUTHZ_PY,
        "src/app/routes/__init__.py": "",
        "src/app/routes/accounts.py": ROUTES_PY,
        "tests/test_authz.py": tests,
        "register.yaml": REGISTER,
        "riskrated.toml": config if config is not None else CONFIG.format(extra=extra),
    }
    if route_tests is not None:
        files["tests/test_routes.py"] = route_tests
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root
