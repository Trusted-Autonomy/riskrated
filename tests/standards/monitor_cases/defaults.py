"""Cases for `defaults.no-insecure-values` and `defaults.settings-documented`."""

from __future__ import annotations

from . import Case

XML_ONLY = {"config/app.xml": "<config><debug>true</debug></config>\n"}

INSECURE = Case(
    violating=(
        ({"config/default.yaml": "server:\n  port: 80\ndebug: true\n"}, "debug mode is on"),
        ({".env.example": "VERIFY_SSL=false\nPORT=80\n"}, "certificate verification is off"),
        ({"settings.toml": '[db]\npassword = "admin"\n'}, "well-known default"),
        ({"config/app.json": '{"cors": {"allowedOrigins": "*"}}'}, "every origin"),
        ({"config/web.ini": "[session]\ncookie_secure = no\n"}, "not marked secure"),
    ),
    clean=(
        {"config/default.yaml": "debug: false\nverify_ssl: true\nport: 80\n"},
        {".env.example": "SESSION_COOKIE_SECURE=true\nDEBUG=0\n"},
        {"settings.toml": '[db]\npassword = "${DB_PASSWORD}"\n'},
        {"config/app.json": '{"cors": {"allowedOrigins": "https://app.test"}}'},
        {"app/defaults.yaml": "tls_verify: yes\n"},
    ),
    unsupported=XML_ONLY,
    masked=(
        (
            {
                "config/default.yaml": (
                    '# debug: true\nnote: "debug: true would be unsafe"\nport: 80\n'
                )
            },
            "evidence",
        ),
    ),
)

DOCUMENTED = Case(
    violating=(
        (
            {".env.example": "SESSION_COOKIE_SECURE=true\n", "README.md": "# app\nRun it.\n"},
            "SESSION_COOKIE_SECURE is not mentioned",
        ),
        (
            {"config/default.yaml": "csrf_enabled: true\n", "docs/guide.md": "Admin guide.\n"},
            "csrf_enabled",
        ),
        ({"default.toml": 'api_token = "${TOKEN}"\n'}, "api_token"),
        (
            {
                "config/default.yaml": "debug: false\nverify_ssl: true\n",
                "README.md": "# debug mode\n",
            },
            "verify_ssl",
        ),
    ),
    clean=(
        {
            ".env.example": "SESSION_COOKIE_SECURE=true\n",
            "docs/admin.md": "`SESSION_COOKIE_SECURE` marks the session cookie secure.\n",
        },
        {
            "config/default.yaml": "csrf_enabled: true\n",
            "README.md": "Set csrf-enabled to keep it.\n",
        },
        {"config/default.yaml": "port: 80\nname: demo\n"},
        {
            "default.toml": "debug = false\n",
            "docs/settings.rst": "Settings\n========\n\ndebug\n  off\n",
        },
    ),
    unsupported=XML_ONLY,
    masked=(
        (
            {"config/default.yaml": "port: 80\n# csrf_enabled: false\n", "README.md": "# app\n"},
            "evidence",
        ),
    ),
)

CASES = {"defaults.no-insecure-values": INSECURE, "defaults.settings-documented": DOCUMENTED}
