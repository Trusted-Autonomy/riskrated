"""Cases for `asvsetests.refusal-test-present`."""

# ruff: noqa: E501  (fixture text is one line per file on purpose)

from __future__ import annotations

from . import Case

GO_TESTS = {"auth/auth_test.go": "package auth\n\nfunc TestCodeReuse(t *testing.T) {}\n"}
UNRELATED = (
    "def test_login_page_renders(client):\n    assert client.get('/login').status_code == 200\n"
)

CASES: dict[str, Case] = {
    "asvsetests.refusal-test-present": Case(
        violating=(
            ({"tests/test_other.py": UNRELATED}, "no test is named for"),
            (
                {
                    "tests/test_codes.py": (
                        "def test_code_reuse():\n    assert issue_code() is not None\n"
                    )
                },
                "none expects a refusal",
            ),
            (
                {
                    "tests/codes.test.js": (
                        "it('reuses a code', () => {\n  expect(a).toBe(1);\n});\n"
                    )
                },
                "none expects a refusal",
            ),
            (
                {
                    "tests/codes.spec.ts": (
                        "describe('grant replay', () => {\n"
                        "  it('is exercised', () => { expect(run()).toBe(true); });\n"
                        "});\n"
                    )
                },
                "none expects a refusal",
            ),
        ),
        clean=(
            {
                "tests/test_codes.py": (
                    "import pytest\n"
                    "def test_code_reuse_rejected():\n"
                    "    with pytest.raises(InvalidGrant):\n"
                    "        redeem(code)\n"
                )
            },
            {
                "tests/test_codes.py": (
                    "def test_replayed_grant(client):\n"
                    "    r = client.post('/token', data=body)\n"
                    "    assert r.status_code == 400\n"
                )
            },
            {
                "tests/codes.test.js": (
                    "it('rejects a reused code', async () => {\n"
                    "  await expect(redeem(code)).rejects.toThrow();\n"
                    "});\n"
                )
            },
            {
                "tests/codes.test.ts": (
                    "test('code redeemed twice', () => {\n  expect(res.status).toBe(400);\n});\n"
                )
            },
            {
                "tests/test_codes.py": (
                    "class TestAuthorizationCode:\n"
                    "    def test_second_redeem(self, client):\n"
                    "        body = client.post('/token').json()\n"
                    "        assert body['error'] == 'invalid_grant'\n"
                )
            },
        ),
        unsupported=GO_TESTS,
        masked=(
            (
                {
                    "tests/test_codes.py": (
                        "# def test_code_reuse():\n"
                        "#     with pytest.raises(InvalidGrant):\n"
                        "#         redeem(code)\n" + UNRELATED
                    ),
                    "tests/codes.test.js": (
                        "// it('code reuse', () => { expect(f()).toThrow(); });\n"
                        "it('renders', () => { expect(1).toBe(1); });\n"
                    ),
                },
                "finding",
            ),
        ),
        args={
            "label": "an authorization code used twice",
            "topic": ["code|grant", "twice|reuse|replay|redeem|second_use"],
        },
    ),
}
