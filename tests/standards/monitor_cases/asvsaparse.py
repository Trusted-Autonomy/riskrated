"""Cases for the `asvsaparse.*` rules (code that reads or runs untrusted input)."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}

EVAL = Case(
    violating=(
        ({"app/e.py": "def f(x):\n    return eval(x)\n"}, "eval()"),
        ({"app/e.py": "def f(x):\n    exec(f'a = {x}')\n"}, "exec()"),
        ({"src/e.js": "export const f = (x) => eval(x);\n"}, "eval()"),
        ({"src/e.js": "export const f = (x) => new Function('a', 'return ' + x);\n"}, "Function()"),
        (
            {
                "src/e.ts": (
                    "import vm from 'node:vm';\n"
                    "export const f = (c: string) => vm.runInNewContext(c);\n"
                )
            },
            "vm.runInNewContext()",
        ),
        (
            {"src/e.js": "export const f = (x) => setTimeout('go(' + x + ')', 10);\n"},
            "setTimeout()",
        ),
    ),
    clean=(
        {"app/e.py": "import ast\n\n\ndef f(x):\n    return ast.literal_eval(x)\n"},
        {"app/e.py": "exec('x = 1')\n"},
        {"app/e.py": "def f(model):\n    return model.eval()\n"},
        {
            "src/e.js": (
                "export const f = (fn) => setTimeout(fn, 10);\n"
                "export const g = () => new Function('return 1');\n"
            )
        },
        {
            "app/e.py": "X = 1\n",
            "tests/test_e.py": "def t(x):\n    return eval(x)\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {"src/e.js": '// eval(x)\nconst s = "eval(x); new Function(y)";\nexport default s;\n'},
            "evidence",
        ),
        (
            {
                "app/e.py": (
                    '"""Never eval(x)."""\n\n\ndef f():\n    # exec(y)\n    return "eval(x)"\n'
                )
            },
            "evidence",
        ),
    ),
)

XML = Case(
    violating=(
        (
            {"app/x.py": "from lxml import etree\n\np = etree.XMLParser(resolve_entities=True)\n"},
            "resolve_entities=True",
        ),
        (
            {
                "app/x.py": (
                    "from lxml import etree\n"
                    "\n"
                    "p = etree.XMLParser(load_dtd=True, no_network=False)\n"
                )
            },
            "XMLParser",
        ),
        (
            {
                "app/x.py": (
                    "import xml.sax\n"
                    "\n"
                    "h = xml.sax.make_parser()\n"
                    "h.setFeature(xml.sax.handler.feature_external_ges, True)\n"
                )
            },
            "external entity",
        ),
        (
            {
                "src/x.js": (
                    "const libxmljs = require('libxmljs');\n"
                    "exports.f = (s) => libxmljs.parseXml(s, { noent: true });\n"
                )
            },
            "noent",
        ),
    ),
    clean=(
        {
            "app/x.py": (
                "from lxml import etree\n"
                "\n"
                "p = etree.XMLParser(resolve_entities=False, no_network=True)\n"
            )
        },
        {
            "app/x.py": (
                "import xml.sax\n"
                "\n"
                "h = xml.sax.make_parser()\n"
                "h.setFeature(xml.sax.handler.feature_external_ges, False)\n"
            )
        },
        {"app/x.py": "import defusedxml.ElementTree as ET\n\nt = ET.parse('a.xml')\n"},
        {
            "src/x.js": (
                "const libxmljs = require('libxmljs');\nexports.f = (s) => libxmljs.parseXml(s);\n"
            )
        },
        {"app/o.py": "def f(resolve_entities=True):\n    return resolve_entities\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/x.js": (
                    "const libxmljs = require('libxmljs');\n"
                    "// parseXml(s, { noent: true })\n"
                    'const s = "parseXml(s, {noent: true})";\n'
                    "export default s;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/x.py": (
                    "from lxml import etree\n"
                    "\n"
                    "\n"
                    "def f():\n"
                    "    # etree.XMLParser(resolve_entities=True)\n"
                    "    return 'XMLParser(load_dtd=True)'\n"
                )
            },
            "evidence",
        ),
    ),
)

DESER = Case(
    violating=(
        (
            {"app/d.py": "import pickle\n\n\ndef f(b):\n    return pickle.loads(b)\n"},
            "pickle.loads()",
        ),
        ({"app/d.py": "import yaml\n\n\ndef f(s):\n    return yaml.load(s)\n"}, "yaml.load()"),
        (
            {
                "app/d.py": (
                    "import yaml\n\n\ndef f(s):\n    return yaml.load(s, Loader=yaml.Loader)\n"
                )
            },
            "yaml.load()",
        ),
        ({"app/d.py": "import torch\n\n\ndef f(p):\n    return torch.load(p)\n"}, "torch.load()"),
        (
            {
                "src/d.js": (
                    "const y = require('js-yaml');\n"
                    "exports.f = (s) => y.load(s, { schema: y.DEFAULT_FULL_SCHEMA });\n"
                )
            },
            "js-yaml",
        ),
        (
            {
                "src/d.js": (
                    "const s = require('node-serialize');\nexports.f = (x) => s.unserialize(x);\n"
                )
            },
            "unserialize()",
        ),
    ),
    clean=(
        {"app/d.py": "import yaml\n\n\ndef f(s):\n    return yaml.safe_load(s)\n"},
        {
            "app/d.py": (
                "import yaml\n\n\ndef f(s):\n    return yaml.load(s, Loader=yaml.SafeLoader)\n"
            )
        },
        {
            "app/d.py": (
                "import json\n"
                "import pickle\n"
                "\n"
                "\n"
                "def f(s, o):\n"
                "    pickle.dumps(o)\n"
                "    return json.loads(s)\n"
            )
        },
        {"app/d.py": "import torch\n\n\ndef f(p):\n    return torch.load(p, weights_only=True)\n"},
        {"src/d.js": "const y = require('js-yaml');\nexports.f = (s) => y.load(s);\n"},
        {
            "app/d.py": "import json\n",
            "tests/test_d.py": "import pickle\n\n\ndef t(b):\n    return pickle.loads(b)\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/d.js": (
                    "const s = require('node-serialize');\n"
                    "// s.unserialize(x)\n"
                    'const t = "s.unserialize(x)";\n'
                    "export default t;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/d.py": (
                    "import json\n"
                    "\n"
                    "\n"
                    "def f():\n"
                    '    """pickle.loads(b) is unsafe."""\n'
                    "    # yaml.load(s)\n"
                    '    return "pickle.loads(b)"\n'
                )
            },
            "evidence",
        ),
    ),
)

BACKTRACK = Case(
    violating=(
        ({"app/r.py": "import re\n\nP = re.compile(r'^(a+)+$')\n"}, "exponential"),
        (
            {"app/r.py": "import re\n\n\ndef f(s):\n    return re.match(r'(\\w+\\s?)*$', s)\n"},
            "exponential",
        ),
        ({"src/r.js": "export const R = /^(\\d+\\.?)+$/;\n"}, "exponential"),
        ({"src/r.ts": "export const R = new RegExp('^(?:x*)*y');\n"}, "exponential"),
    ),
    clean=(
        {"app/r.py": "import re\n\nP = re.compile(r'^(\\d+,)+\\d+$')\n"},
        {"app/r.py": "import re\n\nP = re.compile(r'^(?:/[^/]+)*$')\n"},
        {"app/r.py": "import re\n\nP = re.compile(r'^(a+){1,3}$')\n"},
        {"src/r.js": "export const R = /^[a-z]+(\\.[a-z]+)*$/;\n"},
        {"app/r.py": "import re\n\nP = re.compile(r'(a++)+')\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {"src/r.js": '// /(a+)+$/\nconst s = "(a+)+$";\nexport default s;\n'},
            "evidence",
        ),
        (
            {
                "app/r.py": (
                    "import re\n\n\ndef f():\n    # re.compile(r'(a+)+')\n    return '(a+)+'\n"
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsaparse.dynamic-code-execution": EVAL,
    "asvsaparse.xml-entities-enabled": XML,
    "asvsaparse.unsafe-deserialization": DESER,
    "asvsaparse.regex-backtracking": BACKTRACK,
}
