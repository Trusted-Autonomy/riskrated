"""Cases for the `asvsccfg.*` rules (settings kept in YAML, TOML, JSON, INI and dotenv files)."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}

MIN_LENGTH = Case(
    violating=(
        ({"config.yaml": "auth:\n  password:\n    min_length: 6\n"}, "password.min_length is 6"),
        ({"settings.json": '{"password": {"minLength": 4}}'}, "password.minLength is 4"),
        ({"app.env": "PASSWORD_MIN_LENGTH=5\n"}, "PASSWORD_MIN_LENGTH is 5"),
        ({"conf.toml": "[password]\nmin_length = 7\n"}, "password.min_length is 7"),
    ),
    clean=(
        {"config.yaml": "auth:\n  password:\n    min_length: 12\n"},
        {"settings.json": '{"password": {"minLength": 8}}'},
        {"app.env": "PASSWORD_MIN_LENGTH=10\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "config.yaml": (
                    "note: 'password min_length: 4'\nauth:\n  password:\n"
                    "    # min_length: 4\n    min_length: 12\n"
                )
            },
            "evidence",
        ),
        ({"app.env": "# PASSWORD_MIN_LENGTH=4\nPASSWORD_MIN_LENGTH=12\n"}, "evidence"),
    ),
)

MAX_LENGTH = Case(
    violating=(
        ({"config.yaml": "password:\n  max_length: 20\n"}, "password.max_length is 20"),
        ({"settings.json": '{"password": {"maxLength": 16}}'}, "password.maxLength is 16"),
        ({"app.env": "PASSWORD_MAX_LENGTH=32\n"}, "PASSWORD_MAX_LENGTH is 32"),
    ),
    clean=(
        {"config.yaml": "password:\n  max_length: 128\n"},
        {"settings.json": '{"password": {"maxLength": 256}}'},
        {"app.env": "PASSWORD_MAX_LENGTH=1024\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "config.yaml": (
                    "# max_length: 16\nnote: 'password max_length: 16'\npassword:\n"
                    "  max_length: 128\n"
                )
            },
            "evidence",
        ),
        ({"app.env": "# PASSWORD_MAX_LENGTH=16\nPASSWORD_MAX_LENGTH=128\n"}, "evidence"),
    ),
)

COMPOSITION = Case(
    violating=(
        ({"config.yaml": "password:\n  require_uppercase: true\n"}, "password.require_uppercase"),
        ({"settings.json": '{"password": {"requireDigit": true}}'}, "password.requireDigit"),
        ({"app.env": "PASSWORD_REQUIRE_SYMBOL=true\n"}, "PASSWORD_REQUIRE_SYMBOL"),
    ),
    clean=(
        {"config.yaml": "password:\n  require_uppercase: false\n  min_length: 12\n"},
        {"settings.json": '{"password": {"minLength": 12}}'},
        {"app.env": "PASSWORD_MIN_LENGTH=12\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "config.yaml": (
                    "# require_uppercase: true\nnote: 'password require_digit'\npassword:\n"
                    "  min_length: 12\n"
                )
            },
            "evidence",
        ),
        ({"app.env": "# PASSWORD_REQUIRE_SYMBOL=true\nPASSWORD_MIN_LENGTH=12\n"}, "evidence"),
    ),
)

NO_EXPIRY = Case(
    violating=(
        ({"config.yaml": "password:\n  max_age_days: 90\n"}, "password.max_age_days"),
        ({"settings.json": '{"password": {"expiresInDays": 60}}'}, "password.expiresInDays"),
        ({"app.env": "PASSWORD_MAX_AGE=90\n"}, "PASSWORD_MAX_AGE"),
    ),
    clean=(
        {"config.yaml": "password:\n  min_length: 12\n"},
        {"settings.json": '{"password": {"minLength": 12}, "passwordResetTimeout": 3600}'},
        {"app.env": "PASSWORD_MIN_LENGTH=12\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "config.yaml": (
                    "# max_age_days: 90\nnote: 'password expires_in_days'\npassword:\n"
                    "  min_length: 12\n"
                )
            },
            "evidence",
        ),
        ({"app.env": "# PASSWORD_MAX_AGE=90\nPASSWORD_MIN_LENGTH=12\n"}, "evidence"),
    ),
)

WELL_KNOWN = Case(
    violating=(
        (
            {"users.yaml": "users:\n  - username: admin\n    password: secret\n"},
            "a well-known account name",
        ),
        (
            {"seed.json": '{"users": [{"username": "root", "password": "toor"}]}'},
            "a well-known account name",
        ),
        ({"app.env": "ADMIN_USERNAME=administrator\nADMIN_PASSWORD=x\n"}, "ADMIN_USERNAME"),
    ),
    clean=(
        {"users.yaml": "users:\n  - username: alice\n    password: secret\n"},
        {"seed.json": '{"users": [{"username": "bob", "password": "x"}]}'},
        {"users.yaml": "roles:\n  - name: admin\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "users.yaml": (
                    "# - username: admin\nnote: 'username: root'\nusers:\n  - username: alice\n"
                    "    password: x\n"
                )
            },
            "evidence",
        ),
        ({"app.env": "# ADMIN_USERNAME=root\nADMIN_PASSWORD=x\n"}, "evidence"),
    ),
)

SAML = Case(
    violating=(
        (
            {"saml.yaml": "saml:\n  want_assertions_signed: false\n"},
            "want_assertions_signed is off",
        ),
        ({"saml.json": '{"saml": {"wantAssertionsSigned": false}}'}, "wantAssertionsSigned is off"),
        (
            {"saml.toml": "[saml]\nwant_assertions_signed = false\n"},
            "want_assertions_signed is off",
        ),
    ),
    clean=(
        {"saml.yaml": "saml:\n  want_assertions_signed: true\n"},
        {"saml.json": '{"saml": {"wantAssertionsSigned": true}}'},
        {"saml.toml": "[saml]\nwant_message_signed = true\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "saml.yaml": (
                    "# want_assertions_signed: false\nnote: 'wantAssertionsSigned: false'\nsaml:\n"
                    "  want_assertions_signed: true\n"
                )
            },
            "evidence",
        ),
        (
            {
                "saml.toml": (
                    "# want_assertions_signed = false\n[saml]\nwant_assertions_signed = true\n"
                )
            },
            "evidence",
        ),
    ),
)

LIFETIME = Case(
    violating=(
        ({"mfa.yaml": "otp:\n  ttl_seconds: 3600\n"}, "3600 s, the limit is 600 s"),
        ({"mfa.json": '{"otp": {"expiresInMinutes": 30}}'}, "1800 s, the limit is 600 s"),
        ({"app.env": "OTP_TTL_SECONDS=7200\n"}, "7200 s, the limit is 600 s"),
    ),
    clean=(
        {"mfa.yaml": "otp:\n  ttl_seconds: 300\n"},
        {"mfa.json": '{"otp": {"expiresInMinutes": 5}}'},
        {"app.env": "OTP_TTL_SECONDS=600\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "mfa.yaml": (
                    "# ttl_seconds: 99999\nnote: 'otp ttl_seconds: 99999'\notp:\n"
                    "  ttl_seconds: 300\n"
                )
            },
            "evidence",
        ),
        ({"app.env": "# OTP_TTL_SECONDS=99999\nOTP_TTL_SECONDS=300\n"}, "evidence"),
    ),
    args={"words": ["otp", "passcode", "oob", "code"], "max_seconds": 600},
)

CASES = {
    "asvsccfg.password-min-length": MIN_LENGTH,
    "asvsccfg.password-max-length": MAX_LENGTH,
    "asvsccfg.password-no-composition": COMPOSITION,
    "asvsccfg.password-no-expiry": NO_EXPIRY,
    "asvsccfg.no-wellknown-accounts": WELL_KNOWN,
    "asvsccfg.saml-signatures": SAML,
    "asvsccfg.code-lifetime": LIFETIME,
}
