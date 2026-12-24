"""Cases for the `asvsfsecrets.*` rules (ASVS V13.3.1, V13.2.3).

The secret-shaped values are invented and assembled from parts, so no file here holds a string
that a secret scanner would take for a live credential.
"""

# ruff: noqa: E501  (fixtures keep each source file on one readable line)

from __future__ import annotations

from . import Case

PW = "q8Zp3Xv9" + "Lk2Rm7Tn"  # invented, high-variety literal
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
GO = {"main.go": 'package main\n\nvar password = "' + PW + '"\n'}
GO_CONFIG = {"main.go": 'package main\n\nvar _ = "x"\n'}

SOURCE_SECRETS = Case(
    violating=(
        ({"app/settings.py": f'API_TOKEN = "{PW}"\n'}, "API_TOKEN"),
        (
            {"app/db.py": f'import db\n\nconn = db.connect(host="h", password="{PW}")\n'},
            "password",
        ),
        ({"app/cloud.py": f'KEY = "{AWS}"\n'}, "AWS access key"),
        ({"app/url.py": 'DSN = "postgres://svc:' + PW + '@db.internal/app"\n'}, "password in it"),
        ({"app/keys.py": f'PRIVATE = """{PEM}\nMIIE\n"""\n'}, "private key"),
        ({"lib/cfg.js": f"export const config = {{ apiKey: '{PW}' }};\n"}, "apiKey"),
        ({"lib/gh.ts": f"const t = '{GH}';\nexport default t;\n"}, "GitHub token"),
        (
            {
                "lib/auth.js": f"const headers = {{ Authorization: 'Bearer {PW}' }};\nexport default headers;\n"
            },
            "Authorization",
        ),
    ),
    clean=(
        {
            "app/settings.py": 'import os\n\nAPI_TOKEN = os.environ["API_TOKEN"]\nPASSWORD_FIELD = "password"\n'
        },
        {"app/db.py": 'PASSWORD = "<your-password-here>"\nTOKEN = "${API_TOKEN}"\nSECRET = ""\n'},
        {
            "lib/cfg.js": "export const config = { apiKey: process.env.API_KEY, tokenHeader: 'x-token-name' };\n"
        },
        {
            "lib/cfg.ts": "export const url = 'https://example.com/docs';\nexport const secretPath = '/run/secrets/key';\n"
        },
        {
            "app/url.py": 'DSN = "postgres://svc:${DB_PASSWORD}@db.internal/app"\nOTHER = "https://example.com/a"\n'
        },
    ),
    unsupported=GO,
    masked=(
        (
            {"app/settings.py": f'# API_TOKEN = "{PW}"\nNOTE = "token goes here"\nprint(NOTE)\n'},
            "evidence",
        ),
        (
            {
                "lib/cfg.js": f"// apiKey: '{PW}'\n/* password = '{PW}' */\nconst note = 'set the apiKey';\nexport default note;\n"
            },
            "evidence",
        ),
    ),
)

CONFIG_SECRETS = Case(
    violating=(
        ({"deploy/app.yaml": f"database:\n  password: {PW}\n"}, "password"),
        ({"config/app.toml": f'[service]\napi_key = "{PW}"\n'}, "api_key"),
        ({"config/app.json": f'{{"auth": {{"token": "{PW}"}}}}\n'}, "token"),
        ({".env": f"SECRET_KEY={PW}\n"}, "SECRET_KEY"),
        ({"Dockerfile": f"FROM scratch\nENV API_TOKEN={PW}\n"}, "API_TOKEN"),
        (
            {
                "deploy/compose.yaml": f"services:\n  web:\n    environment:\n      - DB_PASSWORD={PW}\n"
            },
            "DB_PASSWORD",
        ),
        ({"config/app.ini": f"[db]\nurl = postgres://svc:{PW}@db/app\n"}, "password in it"),
        ({"deploy/keys.yaml": f"id: {AWS}\n"}, "AWS access key"),
    ),
    clean=(
        {"deploy/app.yaml": "database:\n  password: ${DB_PASSWORD}\n  user: app\n"},
        {".env": "API_KEY=\nSECRET_KEY=<set me>\n"},
        {"config/app.toml": '[service]\nname = "api"\ntoken_ttl = 3600\n'},
        {".env.example": f"SECRET_KEY={PW}\n", "deploy/app.yaml": "name: x\n"},
        {"config/app.json": '{"password_min_length": 12, "password_field": "password"}\n'},
        {"Dockerfile": "FROM scratch\nARG API_TOKEN\nENV MODE=prod\n"},
    ),
    unsupported=GO_CONFIG,
    masked=(
        ({"deploy/app.yaml": f"database:\n  # password: {PW}\n  user: app\n"}, "evidence"),
        ({".env": f"# SECRET_KEY={PW}\nMODE=prod\n"}, "evidence"),
    ),
)

SOURCE_DEFAULTS = Case(
    violating=(
        ({"app/settings.py": 'ADMIN_PASSWORD = "admin"\n'}, "ADMIN_PASSWORD"),
        (
            {"app/db.py": 'import db\n\nconn = db.connect(user="root", password="root")\n'},
            "password",
        ),
        (
            {"app/users.py": 'SEED = {"username": "alice", "password": "alice"}\n'},
            "same as the user name",
        ),
        ({"app/url.py": 'DSN = "postgres://postgres:postgres@db/app"\n'}, "default user name"),
        ({"lib/cfg.js": "export const admin = { name: 'a', password: 'changeme' };\n"}, "password"),
        ({"lib/db.ts": "export const db = { user: 'sa', password: 'sa' };\n"}, "same as the user"),
    ),
    clean=(
        {
            "app/settings.py": 'import os\n\nADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]\nPASSWORD_FIELD = "password"\n'
        },
        {
            "app/forms.py": 'FIELDS = {"password": "password", "username": "username"}\nPASSWORD = ""\n'
        },
        {
            "lib/cfg.js": "export const admin = { name: 'a', password: process.env.ADMIN_PASSWORD };\n"
        },
        {"lib/db.ts": "export const db = { user: 'svc', password: loadSecret('db') };\n"},
        {"app/url.py": 'DSN = "postgres://svc:${DB_PASSWORD}@db/app"\n'},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/settings.py": '# ADMIN_PASSWORD = "admin"\nNOTE = "password is admin"\nprint(NOTE)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/cfg.js": "// password: 'changeme'\n/* user: 'sa', password: 'sa' */\nconst n = 'admin';\nexport default n;\n"
            },
            "evidence",
        ),
    ),
)

CONFIG_DEFAULTS = Case(
    violating=(
        (
            {
                "deploy/compose.yaml": "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n"
            },
            "POSTGRES_PASSWORD",
        ),
        ({".env": "ADMIN_PASSWORD=admin\n"}, "ADMIN_PASSWORD"),
        ({"config/app.json": '{"user": "app", "password": "app"}\n'}, "same as the user name"),
        ({"Dockerfile": "FROM scratch\nENV DB_PASSWORD=changeme\n"}, "DB_PASSWORD"),
        (
            {
                "deploy/compose.yaml": "services:\n  db:\n    environment:\n      - MYSQL_ROOT_PASSWORD=root\n"
            },
            "MYSQL_ROOT_PASSWORD",
        ),
        ({"config/app.toml": '[db]\nurl = "postgres://admin:admin@db/app"\n'}, "default user name"),
    ),
    clean=(
        {
            "deploy/compose.yaml": "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD}\n"
        },
        {".env": "ADMIN_PASSWORD=\nMODE=prod\n"},
        {"config/app.json": '{"user": "app", "password": "pa$$-from-vault"}\n'},
        {"Dockerfile": "FROM scratch\nARG DB_PASSWORD\nENV MODE=prod\n"},
        {
            "docker-compose.dev.yml": "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n",
            "deploy/app.yaml": "name: x\n",
        },
        {".env.example": "ADMIN_PASSWORD=admin\n", "deploy/app.yaml": "name: x\n"},
    ),
    unsupported=GO_CONFIG,
    masked=(
        (
            {
                "deploy/compose.yaml": "services:\n  db:\n    # POSTGRES_PASSWORD: postgres\n    image: db\n"
            },
            "evidence",
        ),
        ({".env": "# ADMIN_PASSWORD=admin\nMODE=prod\n"}, "evidence"),
    ),
)

CASES = {
    "asvsfsecrets.no-embedded-secrets-source": SOURCE_SECRETS,
    "asvsfsecrets.no-embedded-secrets-config": CONFIG_SECRETS,
    "asvsfsecrets.no-default-credentials-source": SOURCE_DEFAULTS,
    "asvsfsecrets.no-default-credentials-config": CONFIG_DEFAULTS,
}
