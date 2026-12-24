"""Cases for the `asvsepkce.*` rules (PKCE settings and hand-built authorization requests)."""

# ruff: noqa: E501  (fixture text is one line per file on purpose)

from __future__ import annotations

from . import Case

XML_ONLY = {"config/app.xml": "<config><pkce>false</pkce></config>\n"}
GO_ONLY = {
    "cmd/main.go": 'package main\n\nvar url = "https://idp.test/authorize?response_type=code"\n'
}

CASES: dict[str, Case] = {
    "asvsepkce.pkce-enforced-in-config": Case(
        violating=(
            ({"config/oauth.yaml": "client:\n  require_pkce: false\n"}, "requirepkce"),
            ({"oauth.json": '{"pkce": {"required": false}}'}, "required"),
            (
                {"oidc.toml": 'code_challenge_methods_supported = ["S256", "plain"]\n'},
                "plain",
            ),
            ({"config/oauth.yaml": "client:\n  code_challenge_method: plain\n"}, "plain"),
        ),
        clean=(
            {"config/oauth.yaml": "client:\n  require_pkce: true\n"},
            {"oauth.json": '{"pkce": {"required": true}}'},
            {"oidc.yaml": "code_challenge_methods_supported:\n  - S256\n"},
        ),
        unsupported=XML_ONLY,
        masked=(
            (
                {
                    "config/oauth.yaml": (
                        "# require_pkce: false\n"
                        'note: "require_pkce: false is not allowed"\n'
                        "require_pkce: true\n"
                    )
                },
                "evidence",
            ),
        ),
    ),
    "asvsepkce.pkce-enforced-in-source": Case(
        violating=(
            ({"app/oauth.py": "PKCE_REQUIRED = False\n"}, "pkcerequired"),
            ({"src/oauth.js": "const c = { pkce: { required: false } };\n"}, "required"),
            ({"src/oauth.ts": "const c = { codeChallengeMethod: 'plain' };\n"}, "plain"),
            (
                {"app/oauth.py": 'url = base + "&code_challenge_method=plain"\n'},
                "plain",
            ),
        ),
        clean=(
            {"app/oauth.py": "PKCE_REQUIRED = True\n"},
            {"src/oauth.js": "const c = { codeChallengeMethods: ['S256'] };\n"},
            {"src/oauth.ts": "const c = { pkce: { required: true } };\n"},
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/oauth.py": (
                        '"""PKCE_REQUIRED = False is not allowed."""\n'
                        "# PKCE_REQUIRED = False\n"
                        "PKCE_REQUIRED = True\n"
                    ),
                    "src/oauth.js": (
                        "// pkce: { required: false }\nconst c = { pkce: { required: true } };\n"
                    ),
                },
                "evidence",
            ),
        ),
    ),
    "asvsepkce.hand-built-request-has-pkce-or-state": Case(
        violating=(
            (
                {
                    "app/login.py": (
                        'URL = "https://idp.test/authorize?response_type=code&client_id=abc"\n'
                    )
                },
                "authorization request",
            ),
            (
                {
                    "src/login.js": (
                        "const url = 'https://idp.test/authorize?response_type=code&client_id=' + id;\n"
                    )
                },
                "authorization request",
            ),
            (
                {
                    "src/login.ts": (
                        "const url = `https://idp.test/authorize?response_type=code&client_id=${id}`;\n"
                    )
                },
                "authorization request",
            ),
        ),
        clean=(
            {
                "app/login.py": (
                    'URL = "https://idp.test/authorize?response_type=code&client_id=abc&state="\n'
                )
            },
            {
                "src/login.js": (
                    "const url = 'https://idp.test/authorize?response_type=code&client_id=' + id;\n"
                    "const code_challenge = await challengeFor(verifier);\n"
                )
            },
            {
                "app/login.py": (
                    "import secrets\n"
                    "state = secrets.token_urlsafe(16)\n"
                    'URL = "https://idp.test/authorize?response_type=code&client_id=abc"\n'
                )
            },
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/login.py": (
                        "import secrets\n"
                        "state = secrets.token_urlsafe(16)\n"
                        'URL = "https://idp.test/authorize?response_type=code&state="\n'
                    ),
                    "app/notes.py": (
                        '"""Sends the user to https://idp.test/authorize?response_type=code."""\n'
                        "# https://idp.test/authorize?response_type=code&client_id=abc\n"
                        "X = 1\n"
                    ),
                    "src/notes.js": (
                        "// https://idp.test/authorize?response_type=code\nconst x = 1;\n"
                    ),
                },
                "evidence",
            ),
        ),
    ),
}
