"""Cases for the `asvsegrants.*` rules (OAuth grant, scope, redirect and lifetime settings)."""

# ruff: noqa: E501  (fixture text is one line per file on purpose)

from __future__ import annotations

from . import Case

XML_ONLY = {"config/app.xml": "<config><grant>implicit</grant></config>\n"}
GO_ONLY = {"cmd/main.go": 'package main\n\nvar grantTypes = []string{"implicit"}\n'}


def _both(
    name: str,
    cfg_bad: tuple[tuple[dict[str, str], str], ...],
    src_bad: tuple[tuple[dict[str, str], str], ...],
    cfg_ok: tuple[dict[str, str], ...],
    src_ok: tuple[dict[str, str], ...],
    cfg_masked: dict[str, str],
    src_masked: dict[str, str],
    args: dict[str, object] | None = None,
) -> dict[str, Case]:
    extra = args or {}
    return {
        f"asvsegrants.{name}-in-config": Case(
            violating=cfg_bad,
            clean=cfg_ok,
            unsupported=XML_ONLY,
            masked=((cfg_masked, "evidence"),),
            args=extra,
        ),
        f"asvsegrants.{name}-in-source": Case(
            violating=src_bad,
            clean=src_ok,
            unsupported=GO_ONLY,
            masked=((src_masked, "evidence"),),
            args=extra,
        ),
    }


CASES: dict[str, Case] = {}

CASES |= _both(
    "no-implicit-or-password-grant",
    cfg_bad=(
        (
            {
                "config/oauth.yaml": "client:\n  grant_types:\n    - authorization_code\n    - implicit\n"
            },
            "implicit",
        ),
        (
            {"clients.json": '{"clients": [{"grantTypes": ["password", "refresh_token"]}]}'},
            "password",
        ),
        ({"realm.json": '{"clients": [{"implicitFlowEnabled": true}]}'}, "implicitflowenabled"),
        (
            {"app.toml": '[oauth]\ngrant_types = "authorization_code, password"\n'},
            "password",
        ),
    ),
    src_bad=(
        (
            {
                "app/clients.py": 'CLIENTS = {"web": {"grant_types": ["authorization_code", "implicit"]}}\n'
            },
            "implicit",
        ),
        ({"server/config.js": "module.exports = { grantTypes: ['password'] };\n"}, "password"),
        ({"src/client.ts": "const client = { grant_types: ['implicit'] };\n"}, "implicit"),
        (
            {
                "app/server.py": "server.register_grant(grants.ResourceOwnerPasswordCredentialsGrant)\n"
            },
            "password",
        ),
    ),
    cfg_ok=(
        {
            "config/oauth.yaml": "client:\n  grant_types:\n    - authorization_code\n    - refresh_token\n"
        },
        {"clients.json": '{"clients": [{"grantTypes": ["authorization_code"]}]}'},
        {
            "realm.json": '{"clients": [{"implicitFlowEnabled": false, "directAccessGrantsEnabled": false}]}'
        },
    ),
    src_ok=(
        {
            "app/clients.py": 'CLIENTS = {"web": {"grant_types": ["authorization_code", "refresh_token"]}}\n'
        },
        {"server/config.js": "module.exports = { grantTypes: ['authorization_code'] };\n"},
        {"src/client.ts": "const client = { grant_types: ['client_credentials'] };\n"},
    ),
    cfg_masked={
        "config/oauth.yaml": (
            "# grant_types: [implicit]\n"
            'note: "grant_types: implicit is not allowed"\n'
            "grant_types:\n  - authorization_code\n"
        )
    },
    src_masked={
        "app/clients.py": (
            '"""grant_types = ["implicit"] is not allowed."""\n'
            '# grant_types = ["password"]\n'
            'CLIENT = {"grant_types": ["authorization_code"]}\n'
        ),
        "server/config.js": (
            "// grantTypes: ['password']\n"
            "const doc = \"grantTypes: ['implicit']\";\n"
            "module.exports = { grantTypes: ['authorization_code'], doc };\n"
        ),
    },
)

CASES |= _both(
    "response-types-permitted",
    cfg_bad=(
        ({"config/oidc.yaml": "response_types:\n  - code\n  - token\n"}, "token"),
        ({"client.json": '{"responseTypes": ["id_token token"]}'}, "id_token token"),
        ({"oidc.toml": 'response_types_supported = ["code", "code token"]\n'}, "code token"),
        ({"oidc.ini": "[oidc]\nresponse_types = none\n"}, "none"),
    ),
    src_bad=(
        ({"app/oidc.py": 'RESPONSE_TYPES = ["code", "token"]\n'}, "token"),
        (
            {"src/oidc.js": "const c = { responseTypes: ['code id_token token'] };\n"},
            "code id_token token",
        ),
        ({"src/oidc.ts": 'const c = { response_type: "token" };\n'}, "token"),
    ),
    cfg_ok=(
        {"config/oidc.yaml": "response_types:\n  - code\n"},
        {"client.json": '{"responseTypes": ["code", "id_token code"]}'},
        {"oidc.toml": 'response_types_supported = ["code", "code id_token"]\n'},
    ),
    src_ok=(
        {"app/oidc.py": 'RESPONSE_TYPES = ["code"]\n'},
        {"src/oidc.js": "const c = { responseTypes: ['code', 'code id_token'] };\n"},
        {"src/oidc.ts": 'const c = { response_type: "code" };\n'},
    ),
    cfg_masked={
        "config/oidc.yaml": '# response_types: [token]\nnote: "response_types: token"\nresponse_types:\n  - code\n'
    },
    src_masked={
        "app/oidc.py": '# RESPONSE_TYPES = ["token"]\nRESPONSE_TYPES = ["code"]\n',
        "src/oidc.js": "// responseTypes: ['token']\nconst c = { responseTypes: ['code'] };\n",
    },
)

CASES |= _both(
    "authorization-code-lifetime-limited",
    cfg_bad=(
        (
            {"config/oauth.yaml": "oauth:\n  authorization_code_lifetime: 3600\n"},
            "authorizationcodelifetime",
        ),
        (
            {"config/oauth.yaml": "authorization-code-time-to-live: PT1H\n"},
            "authorizationcodetimetolive",
        ),
        ({"oauth.json": '{"authorizationCodeTtlMinutes": 30}'}, "authorizationcodettlminutes"),
        ({"oauth.toml": 'auth_code_expiry = "2h"\n'}, "authcodeexpiry"),
    ),
    src_bad=(
        (
            {"app/oauth.py": "AUTHORIZATION_CODE_EXPIRE_SECONDS = 3600\n"},
            "authorizationcodeexpireseconds",
        ),
        (
            {"src/oauth.js": "const o = { authorizationCodeTTL: 60 * 60 };\n"},
            "authorizationcodettl",
        ),
        (
            {
                "app/oauth.py": (
                    "from datetime import timedelta\n"
                    "server = Server(authorization_code_ttl=timedelta(hours=1))\n"
                )
            },
            "authorizationcodettl",
        ),
    ),
    cfg_ok=(
        {"config/oauth.yaml": "oauth:\n  authorization_code_lifetime: 300\n"},
        {"config/oauth.yaml": "authorization-code-time-to-live: PT5M\n"},
        {"oauth.json": '{"authorizationCodeTtlMinutes": 5}'},
        {"oauth.ini": "[oauth]\nauth_code_expires_in = 600\n"},
    ),
    src_ok=(
        {"app/oauth.py": "AUTHORIZATION_CODE_EXPIRE_SECONDS = 300\n"},
        {"src/oauth.js": "const o = { authorizationCodeTTL: 10 * 60 };\n"},
        {
            "app/oauth.py": (
                "from datetime import timedelta\n"
                "server = Server(authorization_code_ttl=timedelta(minutes=5))\n"
            )
        },
    ),
    cfg_masked={
        "config/oauth.yaml": (
            "# authorization_code_lifetime: 86400\n"
            'note: "authorization_code_lifetime: 86400"\n'
            "authorization_code_lifetime: 120\n"
        )
    },
    src_masked={
        "app/oauth.py": (
            "# AUTHORIZATION_CODE_EXPIRE_SECONDS = 86400\nAUTHORIZATION_CODE_EXPIRE_SECONDS = 120\n"
        ),
        "src/oauth.js": (
            "// authorizationCodeTTL: 86400\n"
            "const note = 'authorizationCodeTTL: 86400';\n"
            "const o = { authorizationCodeTTL: 120, note };\n"
        ),
    },
    args={"max_seconds": 600},
)

CASES |= _both(
    "refresh-token-expires",
    cfg_bad=(
        ({"config/oauth.yaml": "refresh_token_ttl: -1\n"}, "refreshtokenttl"),
        ({"oauth.json": '{"refreshTokenLifetime": "never"}'}, "refreshtokenlifetime"),
        ({"config/oauth.yaml": "refresh_token_never_expires: true\n"}, "refreshtokenneverexpires"),
        ({"oauth.toml": "refresh_token_expires = false\n"}, "refreshtokenexpires"),
    ),
    src_bad=(
        ({"app/oauth.py": "REFRESH_TOKEN_LIFETIME = -1\n"}, "refreshtokenlifetime"),
        ({"src/oauth.js": "const o = { refreshTokenTTL: 'never' };\n"}, "refreshtokenttl"),
        (
            {"src/oauth.ts": "const o = { refreshTokenNeverExpires: true };\n"},
            "refreshtokenneverexpires",
        ),
    ),
    cfg_ok=(
        {"config/oauth.yaml": "refresh_token_ttl: 2592000\n"},
        {"oauth.json": '{"refreshTokenLifetime": "30d"}'},
        {"config/oauth.yaml": "refresh_token_expires: true\n"},
        {"oauth.ini": "[oauth]\nrefresh_token_lifetime = 86400\n"},
    ),
    src_ok=(
        {"app/oauth.py": "REFRESH_TOKEN_LIFETIME = 2592000\n"},
        {"src/oauth.js": "const o = { refreshTokenTTL: 30 * 24 * 3600 };\n"},
        {"src/oauth.ts": "const o = { refreshTokenNeverExpires: false };\n"},
    ),
    cfg_masked={
        "config/oauth.yaml": (
            '# refresh_token_ttl: -1\nnote: "refresh_token_ttl: -1"\nrefresh_token_ttl: 86400\n'
        )
    },
    src_masked={
        "app/oauth.py": "# REFRESH_TOKEN_LIFETIME = -1\nREFRESH_TOKEN_LIFETIME = 86400\n",
        "src/oauth.js": "// refreshTokenTTL: 'never'\nconst o = { refreshTokenTTL: 86400 };\n",
    },
)

CASES |= _both(
    "no-wildcard-scopes",
    cfg_bad=(
        ({"config/oauth.yaml": 'scopes:\n  - "*"\n'}, "*"),
        ({"client.json": '{"client": {"allowedScopes": ["read", "all"]}}'}, "all"),
        ({"oauth.toml": 'scope = "openid *"\n'}, "*"),
        ({"oauth.ini": "[oauth]\ndefault_scopes = api:*\n"}, "api:*"),
    ),
    src_bad=(
        ({"app/oauth.py": 'SCOPES = ["*"]\n'}, "*"),
        ({"src/oauth.js": "const c = { scope: 'full_access' };\n"}, "full_access"),
        ({"src/oauth.ts": "const c = { scopes: ['all'] };\n"}, "all"),
    ),
    cfg_ok=(
        {"config/oauth.yaml": "scopes:\n  - openid\n  - profile\n"},
        {"client.json": '{"client": {"allowedScopes": ["orders.read", "orders.write"]}}'},
        {"oauth.toml": 'scope = "read:orders write:orders"\n'},
    ),
    src_ok=(
        {"app/oauth.py": 'SCOPES = ["openid", "profile"]\n'},
        {"src/oauth.js": "const c = { scope: 'orders:read' };\n"},
        {"src/oauth.ts": "const c = { scopes: ['orders:read', 'orders:write'] };\n"},
    ),
    cfg_masked={"config/oauth.yaml": '# scopes: ["*"]\nnote: "scopes: *"\nscopes:\n  - openid\n'},
    src_masked={
        "app/oauth.py": '# SCOPES = ["*"]\nSCOPES = ["openid"]\n',
        "src/oauth.js": "// scope: 'all'\nconst c = { scope: 'orders:read' };\n",
    },
)

CASES |= _both(
    "redirect-uris-exact",
    cfg_bad=(
        ({"config/oauth.yaml": "redirect_uris:\n  - https://app.test/*\n"}, "https://app.test/*"),
        ({"client.json": '{"redirectUris": ["https://app.test/cb", "/*"]}'}, "/*"),
        ({"oauth.toml": 'redirect_uri_patterns = ["https://.*"]\n'}, "redirecturipatterns"),
        (
            {"oauth.ini": "[client]\nredirect_uris = https://*.app.test/cb\n"},
            "https://*.app.test/cb",
        ),
    ),
    src_bad=(
        ({"app/oauth.py": 'REDIRECT_URIS = ["https://app.test/*"]\n'}, "https://app.test/*"),
        (
            {
                "app/oauth.py": (
                    "def allowed(redirect_uri, registered):\n"
                    "    return registered.startswith(redirect_uri)\n"
                )
            },
            "prefix",
        ),
        (
            {"src/oauth.js": "const ok = (redirectUri, a) => redirectUri.startsWith(a);\n"},
            "prefix",
        ),
        (
            {"src/oauth.ts": "const ok = allowed.some((a) => a.startsWith(redirectUri));\n"},
            "prefix",
        ),
    ),
    cfg_ok=(
        {"config/oauth.yaml": "redirect_uris:\n  - https://app.test/callback\n"},
        {"client.json": '{"redirectUris": ["https://app.test/cb", "https://app.test/cb2"]}'},
        {"oauth.toml": 'redirect_uri = "https://app.test/callback"\n'},
    ),
    src_ok=(
        {
            "app/oauth.py": (
                'REDIRECT_URIS = ["https://app.test/cb"]\n'
                "def allowed(redirect_uri):\n"
                "    return redirect_uri in REDIRECT_URIS\n"
            )
        },
        {"src/oauth.js": "const c = { redirectUris: ['https://app.test/cb'] };\n"},
        {
            "src/oauth.ts": (
                "const c = { redirectUris: ['https://app.test/cb'] };\n"
                "const secure = redirectUri.startsWith('https://');\n"
            )
        },
    ),
    cfg_masked={
        "config/oauth.yaml": (
            '# redirect_uris: ["https://app.test/*"]\n'
            'note: "redirect_uris: https://app.test/*"\n'
            "redirect_uris:\n  - https://app.test/callback\n"
        )
    },
    src_masked={
        "app/oauth.py": (
            '# REDIRECT_URIS = ["https://app.test/*"]\nREDIRECT_URIS = ["https://app.test/cb"]\n'
        ),
        "src/oauth.js": (
            "// redirectUri.startsWith(allowed)\n"
            "const c = { redirectUris: ['https://app.test/cb'] };\n"
        ),
    },
)
