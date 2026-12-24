"""Cases for the `asvsghttp.*` rules."""

from __future__ import annotations

from . import Case

GO = {"client.go": 'package main\n\nfunc get() { http.Get("https://x.test") }\n'}

REDIRECTS = Case(
    violating=(
        (
            {"app/fetch.py": "import requests\n\n\ndef pull(url):\n    return requests.get(url)\n"},
            "follows redirects by default",
        ),
        (
            {
                "app/fetch.py": (
                    "import requests\n\n\ndef pull(url):\n"
                    "    s = requests.Session()\n    return s.post(url, data={})\n"
                )
            },
            "follows redirects by default",
        ),
        (
            {
                "app/fetch.py": (
                    "import requests\n\n\ndef pull(url):\n"
                    "    return requests.get(url, allow_redirects=True)\n"
                )
            },
            "allow_redirects=True",
        ),
        (
            {
                "app/fetch.py": (
                    "import httpx\n\n\nasync def pull(url):\n"
                    "    async with httpx.AsyncClient(follow_redirects=True) as c:\n"
                    "        return await c.get(url)\n"
                )
            },
            "follow_redirects=True",
        ),
        (
            {
                "app/fetch.py": (
                    "from urllib.request import urlopen\n\n\n"
                    "def pull(url):\n    return urlopen(url, timeout=3)\n"
                )
            },
            "urlopen() follows redirects",
        ),
        (
            {
                "lib/fetch.js": (
                    "const axios = require('axios');\n"
                    "async function pull(url) {\n  return axios.get(url, { timeout: 3000 });\n}\n"
                )
            },
            "axios follows redirects",
        ),
        (
            {
                "lib/fetch.ts": (
                    "import fetch from 'node-fetch';\n"
                    "export const pull = (u: string) => fetch(u, { method: 'GET' });\n"
                )
            },
            "fetch follows redirects",
        ),
        (
            {
                "lib/fetch.js": (
                    "import got from 'got';\nexport const pull = (u) => got(u, { timeout: 5 });\n"
                )
            },
            "got follows redirects",
        ),
    ),
    clean=(
        {
            "app/fetch.py": (
                "import requests\n\n\ndef pull(url):\n"
                "    return requests.get(url, allow_redirects=False, timeout=5)\n"
            )
        },
        {
            "app/fetch.py": (
                "import requests\n\n\ndef pull(url):\n"
                "    s = requests.Session()\n    s.max_redirects = 0\n    return s.get(url)\n"
            )
        },
        {
            "app/fetch.py": (
                "import httpx\n\n\ndef pull(url):\n    return httpx.get(url, follow_redirects=False)\n"  # noqa: E501
            )
        },
        {
            "app/db.py": (
                "from sqlalchemy.orm import Session\n\n\n"
                "def one(engine, pk):\n    s = Session(engine)\n    return s.get(User, pk)\n"
            )
        },
        {
            "lib/fetch.js": (
                "const axios = require('axios');\n"
                "const pull = (u) => axios.get(u, { maxRedirects: 0 });\n"
            )
        },
        {
            "lib/fetch.ts": (
                "import fetch from 'node-fetch';\n"
                "export const pull = (u: string) => fetch(u, { redirect: 'manual' });\n"
            )
        },
        {"web/page.js": "export const load = (u) => fetch(u).then((r) => r.json());\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/fetch.py": (
                    '"""Never call requests.get(url) bare."""\n'
                    "# requests.post(url)\nNOTE = 'urlopen(url)'\n"
                )
            },
            "evidence",
        ),
        (
            {
                "lib/fetch.js": (
                    "const axios = require('axios');\n// axios.get(url)\n"
                    "const note = 'axios.post(u, {})';\nmodule.exports = { note };\n"
                )
            },
            "evidence",
        ),
    ),
)

TIMEOUT = Case(
    violating=(
        (
            {"app/fetch.py": "import requests\n\n\ndef pull(url):\n    return requests.get(url)\n"},
            "no timeout",
        ),
        (
            {
                "app/fetch.py": (
                    "import requests\n\n\ndef pull(url):\n"
                    "    return requests.post(url, json={}, allow_redirects=False)\n"
                )
            },
            "no timeout",
        ),
        (
            {
                "app/fetch.py": (
                    "import requests\n\n\ndef pull(url):\n    return requests.get(url, timeout=None)\n"  # noqa: E501
                )
            },
            "timeout=None",
        ),
        (
            {
                "app/fetch.py": (
                    "from urllib.request import urlopen\n\n\n"
                    "def pull(url):\n    return urlopen(url)\n"
                )
            },
            "urlopen() has no timeout",
        ),
        (
            {
                "lib/fetch.js": (
                    "const axios = require('axios');\n"
                    "const pull = (u) => axios.get(u, { maxRedirects: 0 });\n"
                )
            },
            "axios has no timeout",
        ),
        (
            {
                "lib/fetch.ts": (
                    "import fetch from 'node-fetch';\n"
                    "export const pull = (u: string) => fetch(u, { method: 'GET' });\n"
                )
            },
            "fetch has no timeout",
        ),
    ),
    clean=(
        {
            "app/fetch.py": (
                "import requests\n\n\ndef pull(url):\n    return requests.get(url, timeout=5)\n"
            )
        },
        {
            "app/fetch.py": (
                "import httpx\n\n\ndef pull(url):\n    return httpx.get(url)\n"  # httpx has a default  # noqa: E501
            )
        },
        {
            "app/fetch.py": (
                "from urllib.request import urlopen\n\n\n"
                "def pull(url):\n    return urlopen(url, timeout=3)\n"
            )
        },
        {
            "lib/fetch.js": (
                "const axios = require('axios');\n"
                "const api = axios.create({ timeout: 4000 });\nconst pull = (u) => api.get(u);\n"
            )
        },
        {
            "lib/fetch.ts": (
                "import fetch from 'node-fetch';\n"
                "export const pull = (u: string) => fetch(u, { signal: AbortSignal.timeout(3000) });\n"  # noqa: E501
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/fetch.py": (
                    "# requests.get(url)\nNOTE = 'requests.post(u)'\n"
                    '"""urlopen(url) has no timeout"""\n'
                )
            },
            "evidence",
        ),
        (
            {
                "lib/fetch.js": (
                    "const axios = require('axios');\n/* axios.get(u) */\n"
                    'const n = "axios.post(u)";\nmodule.exports = n;\n'
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsghttp.redirects-not-followed": REDIRECTS,
    "asvsghttp.outbound-call-timeout": TIMEOUT,
}
