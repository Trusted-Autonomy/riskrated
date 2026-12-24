"""Cases for the `asvscform.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}
HTML = {"templates/login.html": '<input name="password" type="text">\n'}

MASKED = Case(
    violating=(
        (
            {
                "src/Login.jsx": (
                    'export const F = () => <form><input name="password" type="text" /></form>;\n'
                )
            },
            "has type 'text'",
        ),
        (
            {"src/Login.tsx": 'export const F = () => <input id="password" />;\n'},
            "no type attribute",
        ),
        (
            {
                "src/Login.jsx": (
                    "export const F = () => (\n"
                    '  <TextField label="Secret" name="password" type="text" />\n'
                    ");\n"
                )
            },
            "has type 'text'",
        ),
        (
            {"src/Login.js": 'const f = <input name={"password"} onChange={h} />;\n'},
            "no type attribute",
        ),
    ),
    clean=(
        {"src/Login.jsx": 'export const F = () => <input type="password" name="pw" />;\n'},
        {
            "src/Login.jsx": (
                "export const F = () => (\n"
                "  <TextField label=\"Pw\" name=\"password\" type={show ? 'text' : 'password'} />\n"
                ");\n"
            )
        },
        {
            "src/Login.tsx": (
                'export const F = () => <><input name="username" type="text" />'
                '<input name="password" type="password" /></>;\n'
            )
        },
    ),
    unsupported=HTML,
    masked=(
        (
            {
                "src/Login.jsx": (
                    '// <input name="password" type="text" />\n'
                    'const s = \'<input id="password" type="text" />\';\n'
                    'export const F = () => <input type="password" />;\n'
                )
            },
            "evidence",
        ),
        (
            {
                "src/Login.jsx": (
                    '/* <input name="password" /> */\n'
                    'export const F = () => <input type="password" />;\n'
                )
            },
            "evidence",
        ),
    ),
)

PASTE = Case(
    violating=(
        (
            {
                "src/Login.jsx": (
                    'const F = () => <input type="password" onPaste={(e) => e.preventDefault()} '
                    "/>;\n"
                )
            },
            "blocks pasting",
        ),
        (
            {"src/Login.jsx": 'const F = () => <input type="password" autoComplete="off" />;\n'},
            "autocomplete off",
        ),
        (
            {
                "src/login.js": (
                    "const el = document.getElementById('password');\n"
                    "el.addEventListener('paste', (e) => { e.preventDefault(); });\n"
                )
            },
            "paste handler blocks pasting",
        ),
        (
            {
                "src/Login.tsx": (
                    'const F = () => <TextField type="password" autoComplete={"off"} />;\n'
                )
            },
            "autocomplete off",
        ),
    ),
    clean=(
        {
            "src/Login.jsx": (
                'const F = () => <input type="password" autoComplete="current-password" />;\n'
            )
        },
        {"src/Login.jsx": 'const F = () => <input type="password" onChange={handle} />;\n'},
        {
            "src/Login.js": (
                "document.getElementById('comment').addEventListener('paste', e => "
                "e.preventDefault());\n"
                "const x = 1;\n"
                'const F = () => <input type="password" />;\n'
            )
        },
    ),
    unsupported=HTML,
    masked=(
        (
            {
                "src/Login.jsx": (
                    '// <input type="password" onPaste={e => e.preventDefault()} />\n'
                    'const s = \'<input type="password" autoComplete="off" />\';\n'
                    'const F = () => <input type="password" />;\n'
                )
            },
            "evidence",
        ),
        (
            {
                "src/Login.jsx": (
                    "/* el.addEventListener('paste', e => e.preventDefault()) // password */\n"
                    'const F = () => <input type="password" />;\n'
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvscform.password-input-masked": MASKED,
    "asvscform.paste-and-managers-allowed": PASTE,
}
