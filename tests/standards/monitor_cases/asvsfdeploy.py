"""Cases for the `asvsfdeploy.*` rules (ASVS V13.4.1, V13.4.2)."""

# ruff: noqa: E501  (fixtures keep each source file on one readable line)

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nvar debug = true\n"}

VCS = Case(
    violating=(
        ({"Dockerfile": "FROM python:3.12\nCOPY . /app\n"}, "whole build context"),
        (
            {"Dockerfile": 'FROM node:20\nWORKDIR /app\nADD . .\nCMD ["node", "a.js"]\n'},
            "whole build context",
        ),
        (
            {"services/api/Dockerfile": "FROM alpine\nCOPY --chown=app:app * /srv/\n"},
            "whole build context",
        ),
        ({"Dockerfile": "FROM alpine\nCOPY .git /srv/.git\n"}, "source control metadata"),
        (
            {
                "Dockerfile": "FROM golang:1.22 AS build\nRUN go version\n\nFROM alpine\nCOPY . /app\n"
            },
            "whole build context",
        ),
    ),
    clean=(
        {"Dockerfile": "FROM python:3.12\nCOPY requirements.txt /app/\nCOPY src/ /app/src/\n"},
        {
            "Dockerfile": "FROM golang:1.22 AS build\nCOPY . /src\n\nFROM alpine\nCOPY --from=build /out/app /app\n"
        },
        {"Dockerfile": "FROM alpine\nADD https://example.invalid/a.tar.gz /opt/\nRUN echo ok\n"},
        {"Dockerfile": 'FROM alpine\nCOPY ["package.json", "/app/"]\n'},
    ),
    unsupported={"main.go": "package main\n"},
    masked=(
        ({"Dockerfile": "FROM alpine\n# COPY . /app\nRUN echo 'COPY . /app'\n"}, "evidence"),
        ({"Dockerfile": "FROM alpine\nCOPY app.py /app/\n# COPY .git /x\n"}, "evidence"),
    ),
)

DEBUG_SRC = Case(
    violating=(
        (
            {
                "app/main.py": "from flask import Flask\n\napp = Flask(__name__)\napp.run(debug=True)\n"
            },
            "debug=True",
        ),
        ({"app/settings.py": "DEBUG = True\nALLOWED_HOSTS = []\n"}, "DEBUG is set"),
        (
            {
                "app/main.py": "import uvicorn\nfrom fastapi import FastAPI\n\napp = FastAPI(debug=True)\n"
            },
            "debug=True",
        ),
        (
            {
                "app/main.py": "def make(app):\n    app.debug = True\n    app.config['DEBUG'] = True\n"
            },
            "debug",
        ),
        (
            {"lib/boot.js": "process.env.NODE_ENV = 'development';\nrequire('./server');\n"},
            "NODE_ENV",
        ),
        (
            {
                "lib/server.ts": "import express from 'express';\nconst app = express();\napp.set('env', 'development');\n"
            },
            "development",
        ),
    ),
    clean=(
        {
            "app/main.py": "from flask import Flask\n\napp = Flask(__name__)\n\nif __name__ == '__main__':\n    app.run(debug=True)\n"
        },
        {
            "app/settings.py": "import os\n\nDEBUG = os.environ.get('DEBUG') == '1'\nALLOWED_HOSTS = ['x']\n"
        },
        {"app/main.py": "from flask import Flask\n\napp = Flask(__name__)\napp.run(debug=False)\n"},
        {
            "lib/boot.js": "if (process.env.NODE_ENV !== 'production') { console.log('dev'); }\nprocess.env.NODE_ENV = 'production';\n"
        },
        {"dev/main.py": "DEBUG = True\n", "app/ok.py": "X = 1\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/main.py": '"""Set DEBUG = True only locally."""\n# app.run(debug=True)\nNOTE = "DEBUG = True"\nprint(NOTE)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/boot.js": "// process.env.NODE_ENV = 'development';\n/* app.set('env', 'development') */\nconst s = 'NODE_ENV = development';\nexport default s;\n"
            },
            "evidence",
        ),
    ),
)

DEBUG_CFG = Case(
    violating=(
        ({"config/app.yaml": "server:\n  debug: true\n"}, "debug"),
        ({".env": "FLASK_DEBUG=1\nPORT=80\n"}, "FLASK_DEBUG"),
        ({"Dockerfile": "FROM node:20\nENV NODE_ENV=development\n"}, "NODE_ENV"),
        ({"config/app.toml": '[app]\nenvironment = "development"\n'}, "environment"),
        ({"config/app.json": '{"debugMode": true}\n'}, "debugMode"),
        (
            {"deploy/compose.yaml": "services:\n  web:\n    environment:\n      - APP_ENV=dev\n"},
            "APP_ENV",
        ),
    ),
    clean=(
        {"config/app.yaml": "server:\n  debug: false\n  environment: production\n"},
        {".env": "FLASK_DEBUG=0\nPORT=80\n"},
        {"Dockerfile": "FROM node:20\nENV NODE_ENV=production\n"},
        {"config/app.json": '{"debugger_name": "x", "level": "info"}\n'},
        {"config/app.dev.yaml": "debug: true\n", "config/app.yaml": "debug: false\n"},
        {".env.example": "FLASK_DEBUG=1\n", "config/app.yaml": "name: x\n"},
    ),
    unsupported={"main.go": "package main\n"},
    masked=(
        ({"config/app.yaml": "server:\n  # debug: true\n  port: 80\n"}, "evidence"),
        ({".env": "# FLASK_DEBUG=1\nPORT=80\n"}, "evidence"),
    ),
)

CASES = {
    "asvsfdeploy.no-source-control-metadata-in-image": VCS,
    "asvsfdeploy.no-debug-mode-source": DEBUG_SRC,
    "asvsfdeploy.no-debug-mode-config": DEBUG_CFG,
}
