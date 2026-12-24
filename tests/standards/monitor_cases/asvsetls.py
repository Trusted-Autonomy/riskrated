"""Cases for the `asvsetls.*` rules (certificate verification, plain service URLs, mTLS)."""

# ruff: noqa: E501  (fixture text is one line per file on purpose)

from __future__ import annotations

from . import Case

XML_ONLY = {"config/app.xml": "<config><url>http://billing.internal</url></config>\n"}
GO_ONLY = {"cmd/main.go": "package main\n\nvar c = tls.Config{InsecureSkipVerify: true}\n"}
SHELL_ONLY = {"scripts/fetch.sh": "curl -k https://billing.internal/x\n"}

MTLS_SERVER_OK = (
    "import ssl\n"
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
    'ctx.load_cert_chain("srv.pem")\n'
    'ctx.load_verify_locations("clients-ca.pem")\n'
    "ctx.verify_mode = ssl.CERT_REQUIRED\n"
)

CASES: dict[str, Case] = {
    "asvsetls.tls-verification-not-disabled": Case(
        violating=(
            (
                {"app/client.py": "import requests\nr = requests.get(url, verify=False)\n"},
                "verify is off",
            ),
            (
                {"app/client.py": "import ssl\nctx = ssl._create_unverified_context()\n"},
                "unverified TLS context",
            ),
            (
                {
                    "app/client.py": "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\n"
                },
                "checkhostname is off",
            ),
            (
                {
                    "src/client.js": "const agent = new https.Agent({ rejectUnauthorized: false });\n"
                },
                "rejectunauthorized is off",
            ),
            (
                {"src/boot.ts": 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n'},
                "nodetlsrejectunauthorized is 0",
            ),
            (
                {"src/client.js": "const o = { checkServerIdentity: () => undefined };\n"},
                "checkServerIdentity",
            ),
            (
                {"app/client.py": "import ssl\nctx.verify_mode = ssl.CERT_NONE\n"},
                "CERT_NONE",
            ),
        ),
        clean=(
            {
                "app/client.py": 'import requests\nr = requests.get(url, verify="/etc/ssl/internal-ca.pem")\n'
            },
            {"app/client.py": "import ssl\nctx = ssl.create_default_context(cafile=path)\n"},
            {
                "src/client.js": "const agent = new https.Agent({ ca: fs.readFileSync(p), rejectUnauthorized: true });\n"
            },
            {
                "app/tokens.py": (
                    "import jwt\n"
                    'claims = jwt.decode(token, options={"verify_signature": False}, verify=False)\n'
                    "ok = requests.get(url)\n"
                )
            },
            {"app/server.py": MTLS_SERVER_OK},
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/client.py": (
                        '"""Never call requests.get(url, verify=False)."""\n'
                        "# r = requests.get(url, verify=False)\n"
                        'NOTE = "ctx.check_hostname = False"\n'
                    ),
                    "src/client.js": (
                        "// const a = new https.Agent({ rejectUnauthorized: false });\n"
                        "const note = \"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'\";\n"
                    ),
                },
                "evidence",
            ),
        ),
    ),
    "asvsetls.tls-verification-not-disabled-in-environment": Case(
        violating=(
            (
                {"Dockerfile": "FROM node:20\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"},
                "NODE_TLS_REJECT_UNAUTHORIZED is set to 0",
            ),
            (
                {
                    ".github/workflows/ci.yml": (
                        "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                        "    steps:\n      - run: curl -k https://internal.svc/x\n"
                    )
                },
                "curl with -k/--insecure",
            ),
            (
                {".env": "NODE_TLS_REJECT_UNAUTHORIZED=0\nPORT=80\n"},
                "nodetlsrejectunauthorized is 0",
            ),
            (
                {
                    "docker-compose.yml": (
                        "services:\n  app:\n    image: app\n    environment:\n"
                        "      - GIT_SSL_NO_VERIFY=true\n"
                    )
                },
                "GIT_SSL_NO_VERIFY is set",
            ),
            (
                {"Dockerfile": "FROM debian\nRUN wget --no-check-certificate https://x.test/y\n"},
                "wget --no-check-certificate",
            ),
            ({"config/app.yaml": "client:\n  verify_ssl: false\n"}, "verifyssl is off"),
        ),
        clean=(
            {"Dockerfile": "FROM debian\nRUN curl -fsSL https://x.test/y -o /tmp/y\n"},
            {"Dockerfile": "FROM debian\nRUN curl --cacert /etc/ssl/ca.pem https://x.test/y\n"},
            {
                ".github/workflows/ci.yml": (
                    "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                    "    steps:\n      - run: make test\n"
                )
            },
            {".env": "VERIFY_SSL=true\nPORT=80\n"},
            {"config/app.yaml": "client:\n  verify_ssl: true\n"},
        ),
        unsupported=SHELL_ONLY,
        masked=(
            (
                {
                    "Dockerfile": (
                        "FROM debian\n# ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
                        'RUN echo "do not use curl -k" > /tmp/note\n'
                    ),
                    ".github/workflows/ci.yml": (
                        "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                        "    steps:\n      # - run: curl -k https://internal.svc/x\n      - run: make test\n"
                    ),
                },
                "evidence",
            ),
        ),
    ),
    "asvsetls.no-plain-service-urls-in-config": Case(
        violating=(
            (
                {
                    "config/app.yaml": (
                        "services:\n  billing_url: http://billing.internal:8080\n"
                        "  auth_url: https://auth.internal\n"
                    )
                },
                "unencrypted http:// URL to billing.internal",
            ),
            ({"app.json": '{"cacheUrl": "redis://cache.internal:6379"}'}, "redis://"),
            (
                {
                    "docker-compose.yml": (
                        "services:\n  app:\n    image: app\n    environment:\n"
                        "      - AUTH_ENDPOINT=http://auth.svc/v1\n"
                    )
                },
                "http:// URL to auth.svc",
            ),
            ({"app.toml": 'broker = "amqp://mq.internal"\n'}, "amqp://"),
            (
                {
                    "k8s/deploy.yaml": (
                        "spec:\n  containers:\n    - name: api\n      env:\n"
                        "        - name: API_URL\n          value: http://api.svc\n"
                    )
                },
                "http:// URL to api.svc",
            ),
        ),
        clean=(
            {"config/app.yaml": "services:\n  billing_url: https://billing.internal:8443\n"},
            {
                "app.json": '{"cacheUrl": "rediss://cache.internal:6380", "devUrl": "http://localhost:3000"}'
            },
            {
                "docker-compose.yml": (
                    "services:\n  app:\n    image: app\n    environment:\n"
                    "      - AUTH_ENDPOINT=https://auth.svc/v1\n      - LOCAL_URL=http://127.0.0.1:9\n"
                )
            },
            {
                "app.toml": 'broker = "amqps://mq.internal"\nbroker_templated = "http://${BROKER_HOST}"\n'
            },
        ),
        unsupported=XML_ONLY,
        masked=(
            (
                {
                    "config/app.yaml": (
                        "# billing_url: http://billing.internal\n"
                        'description: "see http://old.corp.internal/wiki"\n'
                        "billing_url: https://billing.internal\n"
                    ),
                    "package.json": '{"homepage": "http://docs.corp.internal", "apiUrl": "https://api.internal"}',
                },
                "evidence",
            ),
        ),
    ),
    "asvsetls.no-plain-service-urls-in-source": Case(
        violating=(
            (
                {"app/client.py": 'BILLING_URL = "http://billing.internal:8080"\n'},
                "unencrypted http:// URL to billing.internal",
            ),
            (
                {
                    "app/client.py": 'import requests\nr = requests.get("http://auth.internal/v1/keys")\n'
                },
                "auth.internal",
            ),
            (
                {"src/client.js": "const r = await fetch('http://inventory.internal/api');\n"},
                "inventory.internal",
            ),
            (
                {"src/client.ts": 'const r = await axios.get("http://orders.svc/api");\n'},
                "orders.svc",
            ),
            (
                {"app/client.py": 'client = Client(base_url="ws://stream.internal")\n'},
                "stream.internal",
            ),
        ),
        clean=(
            {"app/client.py": 'BILLING_URL = "https://billing.internal:8443"\n'},
            {
                "app/client.py": 'import requests\nr = requests.get("http://localhost:8000/health")\nr2 = requests.get("https://auth.internal/x")\n'
            },
            {"src/client.js": "const r = await fetch('https://inventory.internal/api');\n"},
            {
                "src/client.ts": 'const r = await axios.get(`http://${host}/api`);\nconst apiUrl = "https://a.internal";\n'
            },
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/client.py": (
                        '"""Used to call http://billing.internal/old."""\n'
                        '# BILLING_URL = "http://billing.internal"\n'
                        'LOG = "see http://billing.internal/wiki"\n'
                        'BILLING_URL = "https://billing.internal"\n'
                    ),
                    "src/client.js": (
                        "// fetch('http://inventory.internal/api')\n"
                        "const r = fetch('https://inventory.internal/api');\n"
                    ),
                },
                "evidence",
            ),
        ),
    ),
    "asvsetls.mtls-client-certificates-verified": Case(
        violating=(
            (
                {
                    "app/server.py": (
                        "import ssl\n"
                        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                        'ctx.load_cert_chain("srv.pem")\n'
                        'ctx.load_verify_locations("clients-ca.pem")\n'
                    )
                },
                "never CERT_REQUIRED",
            ),
            (
                {
                    "app/server.py": (
                        "import ssl\n"
                        "ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile='ca.pem')\n"
                    )
                },
                "never CERT_REQUIRED",
            ),
            (
                {
                    "app/server.py": (
                        "import ssl\n"
                        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                        'ctx.load_verify_locations("ca.pem")\n'
                        "ctx.verify_mode = ssl.CERT_NONE\n"
                    )
                },
                "never CERT_REQUIRED",
            ),
            (
                {
                    "src/server.js": (
                        "const s = https.createServer({ key, cert, requestCert: true, "
                        "rejectUnauthorized: false }, app);\n"
                    )
                },
                "requestCert is true",
            ),
        ),
        clean=(
            {"app/server.py": MTLS_SERVER_OK},
            {
                "app/server.py": (
                    "import ssl\n"
                    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                    'ctx.load_verify_locations("clients-ca.pem")\n'
                    "ctx.verify_mode = ssl.CERT_OPTIONAL\n"
                )
            },
            {
                "src/server.js": (
                    "const s = https.createServer({ key, cert, ca, requestCert: true, "
                    "rejectUnauthorized: true }, app);\n"
                )
            },
            {
                "src/server.ts": (
                    "const s = https.createServer({ requestCert: true, rejectUnauthorized: false }, "
                    "(req, res) => { if (!req.socket.authorized) { res.writeHead(401); } });\n"
                )
            },
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/server.py": MTLS_SERVER_OK,
                    "app/notes.py": (
                        "# ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                        "# ctx.load_verify_locations('ca.pem')\n"
                        'NOTE = "requestCert: true, rejectUnauthorized: false"\n'
                    ),
                    "src/notes.js": (
                        "// https.createServer({ requestCert: true, rejectUnauthorized: false })\n"
                        "const x = 1;\n"
                    ),
                },
                "evidence",
            ),
        ),
    ),
}
