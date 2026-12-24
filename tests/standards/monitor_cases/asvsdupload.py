"""Cases for the `asvsdupload.*` rules. Every fixture is invented."""
# ruff: noqa: E501  (each fixture is a one-line source string; breaking it would hide the file layout)
from __future__ import annotations

from . import Case

GO = {"web/files.go": "package web\n\nfunc Upload() {}\n"}

SIZE = Case(
    violating=(
        (
            {
                "app.py": "from flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route('/up', methods=['POST'])\ndef up():\n    f = request.files['f']\n    f.save('/srv/x')\n    return 'ok'\n"
            },
            "no size limit is named",
        ),
        (
            {
                "api.py": "from fastapi import FastAPI, UploadFile\n\napp = FastAPI()\n\n\n@app.post('/up')\nasync def up(file: UploadFile):\n    return {'name': file.filename}\n"
            },
            "no size limit is named",
        ),
        (
            {
                "server.js": "const multer = require('multer');\nconst upload = multer({ dest: 'uploads/' });\napp.post('/up', upload.single('f'), (req, res) => res.end());\n"
            },
            "no size limit is named",
        ),
        (
            {
                "server.ts": "import busboy from 'busboy';\nexport function handle(req: Req) {\n  const bb = busboy({ headers: req.headers });\n  return bb;\n}\n"
            },
            "no size limit is named",
        ),
    ),
    clean=(
        {
            "app.py": "from flask import Flask, request\n\napp = Flask(__name__)\napp.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024\n\n\n@app.route('/up', methods=['POST'])\ndef up():\n    request.files['f'].save('/srv/x')\n"
        },
        {
            "api.py": "from fastapi import UploadFile\n\nMAX = 1000\n\n\nasync def up(file: UploadFile):\n    if file.size > MAX:\n        raise ValueError('too big')\n"
        },
        {
            "server.js": "const multer = require('multer');\nconst upload = multer({ dest: 'u/', limits: { fileSize: 1000000 } });\n"
        },
        {
            "settings.py": "DATA_UPLOAD_MAX_MEMORY_SIZE = 2621440\n",
            "forms.py": "from django import forms\n\n\nclass F(forms.Form):\n    doc = forms.FileField()\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": "from flask import request\n# app.config['MAX_CONTENT_LENGTH'] = 1\nNOTE = 'MAX_CONTENT_LENGTH'\n\n\ndef up():\n    request.files['f'].save('/srv/x')\n"
            },
            "finding",
        ),
        (
            {
                "server.js": "const multer = require('multer');\n// limits: { fileSize: 10 }\nconst note = 'fileSize';\nconst upload = multer({ dest: 'u/' });\n"
            },
            "finding",
        ),
    ),
)

TYPE = Case(
    violating=(
        (
            {
                "app.py": "from flask import request\nfrom werkzeug.utils import secure_filename\n\n\ndef up():\n    f = request.files['f']\n    f.save('/srv/' + secure_filename(f.filename))\n"
            },
            "up() receives an uploaded file but does not check",
        ),
        (
            {
                "api.py": "from fastapi import UploadFile\n\n\nasync def up(file: UploadFile):\n    data = await file.read()\n    open('/srv/x', 'wb').write(data)\n"
            },
            "up() receives an uploaded file",
        ),
        (
            {
                "views.py": "from django.http import HttpResponse\n\n\ndef avatar(request):\n    blob = request.FILES['avatar']\n    store(blob)\n"
            },
            "avatar() receives an uploaded file",
        ),
        (
            {
                "server.js": "const multer = require('multer');\nconst upload = multer({ dest: 'u/' });\napp.post('/up', upload.single('f'), (req, res) => res.end());\n"
            },
            "nowhere in the file checks",
        ),
    ),
    clean=(
        {
            "app.py": "import os\nfrom flask import request\n\nALLOWED = {'.png', '.jpg'}\n\n\ndef up():\n    f = request.files['f']\n    if os.path.splitext(f.filename)[1].lower() not in ALLOWED:\n        raise ValueError('type')\n    f.save('/srv/x')\n"
        },
        {
            "api.py": "from fastapi import UploadFile\n\n\nasync def up(file: UploadFile):\n    if file.content_type not in ('image/png',):\n        raise ValueError('type')\n"
        },
        {
            "views.py": "import magic\nfrom django.http import HttpResponse\n\n\ndef doc(request):\n    blob = request.FILES['d']\n    if magic.from_buffer(blob.read(2048), mime=True) != 'application/pdf':\n        raise ValueError\n"
        },
        {
            "server.js": "const multer = require('multer');\nconst upload = multer({ dest: 'u/', fileFilter: (req, file, cb) => cb(null, file.mimetype === 'image/png') });\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": "from flask import request\n\n\ndef up():\n    # check ALLOWED extensions and mimetype here\n    f = request.files['f']\n    note = 'splitext mimetype'\n    f.save('/srv/x')\n"
            },
            "finding",
        ),
        (
            {
                "server.js": "const multer = require('multer');\n// fileFilter: only png\nconst note = 'mimetype check';\nconst upload = multer({ dest: 'u/' });\n"
            },
            "finding",
        ),
    ),
)

TAR = Case(
    violating=(
        (
            {
                "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    tf = tarfile.open(path)\n    tf.extractall(dest)\n"
            },
            "extractall() unpacks a tar archive with no filter",
        ),
        (
            {
                "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    with tarfile.open(path, 'r:gz') as t:\n        t.extract('a.txt', dest)\n"
            },
            "extract() unpacks a tar archive",
        ),
        (
            {
                "unpack.py": "import shutil\n\n\ndef unpack(path, dest):\n    shutil.unpack_archive(path, dest)\n"
            },
            "unpack_archive() unpacks a tar archive",
        ),
        (
            {
                "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    tarfile.open(path).extractall(dest, filter='fully_trusted')\n"
            },
            "extractall() unpacks a tar archive",
        ),
    ),
    clean=(
        {
            "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    with tarfile.open(path) as t:\n        t.extractall(dest, filter='data')\n"
        },
        {
            "unpack.py": "import os\nimport tarfile\n\n\ndef unpack(path, dest):\n    with tarfile.open(path) as t:\n        for m in t.getmembers():\n            if m.issym() or m.islnk():\n                raise ValueError(m.name)\n            if os.path.commonpath([dest, os.path.realpath(os.path.join(dest, m.name))]) != dest:\n                raise ValueError(m.name)\n        t.extractall(dest)\n"
        },
        {
            "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    t = tarfile.open(path)\n    t.extractall(dest, members=safe_members(t))\n"
        },
        {
            "unpack.py": "import zipfile\n\n\ndef unpack(path, dest):\n    with zipfile.ZipFile(path) as z:\n        z.extractall(dest)\n"
        },
        {
            "unpack.py": "import tarfile\n\ntarfile.TarFile.extraction_filter = staticmethod(tarfile.data_filter)\n\n\ndef unpack(path, dest):\n    tarfile.open(path).extractall(dest)\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    # t.extractall(dest, filter='data') is the safe form\n    t = tarfile.open(path)\n    note = \"filter='data' commonpath issym\"\n    t.extractall(dest)\n"
            },
            "finding",
        ),
        (
            {
                "unpack.py": "import zipfile\n\nDOC = 'tarfile.open(p).extractall(d)'\n# tf = tarfile.open(p); tf.extractall(d)\n\n\ndef unpack(path, dest):\n    zipfile.ZipFile(path).extractall(dest)\n"
            },
            "evidence",
        ),
    ),
)

ARCHIVE_SIZE = Case(
    violating=(
        (
            {
                "unpack.py": "import zipfile\n\n\ndef unpack(path, dest):\n    with zipfile.ZipFile(path) as z:\n        z.extractall(dest)\n"
            },
            "compares no member size",
        ),
        (
            {
                "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    t = tarfile.open(path)\n    t.extractall(dest, filter='data')\n"
            },
            "compares no member size",
        ),
        (
            {
                "unpack.py": "import shutil\n\n\ndef unpack(path, dest):\n    shutil.unpack_archive(path, dest)\n"
            },
            "unpack_archive() unpacks an archive",
        ),
    ),
    clean=(
        {
            "unpack.py": "import zipfile\n\nMAX = 10_000_000\n\n\ndef unpack(path, dest):\n    with zipfile.ZipFile(path) as z:\n        if sum(i.file_size for i in z.infolist()) > MAX:\n            raise ValueError\n        z.extractall(dest)\n"
        },
        {
            "unpack.py": "import zipfile\n\n\ndef unpack(path, dest):\n    with zipfile.ZipFile(path) as z:\n        if len(z.namelist()) > 1000:\n            raise ValueError\n        z.extractall(dest)\n"
        },
        {
            "unpack.py": "import tarfile\n\n\ndef unpack(path, dest):\n    t = tarfile.open(path)\n    total = 0\n    for m in t.getmembers():\n        total += m.size\n        if total > 5_000_000:\n            raise ValueError\n    t.extractall(dest, filter='data')\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "unpack.py": "import zipfile\n\n\ndef unpack(path, dest):\n    # if info.file_size > MAX: refuse\n    note = 'file_size > 5'\n    zipfile.ZipFile(path).extractall(dest)\n"
            },
            "finding",
        ),
    ),
)

IMAGE = Case(
    violating=(
        (
            {
                "img.py": "from PIL import Image\n\n\ndef thumb(path):\n    im = Image.open(path)\n    im.thumbnail((64, 64))\n    return im\n"
            },
            "thumb() opens an image and compares no width",
        ),
        (
            {
                "img.py": "import PIL.Image\n\n\ndef load(f):\n    return PIL.Image.open(f).convert('RGB')\n"
            },
            "load() opens an image",
        ),
        (
            {
                "img.js": "const sharp = require('sharp');\nexports.resize = (buf) => sharp(buf).resize(100).toBuffer();\n"
            },
            "compares no width, height or pixel count",
        ),
        (
            {
                "img.ts": "import Jimp from 'jimp';\nexport async function open(p: string) {\n  return Jimp.read(p);\n}\n"
            },
            "compares no width, height or pixel count",
        ),
    ),
    clean=(
        {
            "img.py": "from PIL import Image\n\n\ndef thumb(path):\n    im = Image.open(path)\n    if im.width > 4000 or im.height > 4000:\n        raise ValueError\n    return im\n"
        },
        {
            "img.py": "from PIL import Image\n\nImage.MAX_IMAGE_PIXELS = 20_000_000\n\n\ndef thumb(path):\n    return Image.open(path)\n"
        },
        {
            "img.py": "from PIL import Image\n\n\ndef thumb(path):\n    im = Image.open(path)\n    if im.size[0] * im.size[1] > 10_000_000:\n        raise ValueError\n"
        },
        {
            "img.js": "const sharp = require('sharp');\nexports.info = async (buf) => {\n  const meta = await sharp(buf).metadata();\n  if (meta.width > 5000) throw new Error('wide');\n};\n"
        },
        {
            "img.ts": "import sharp from 'sharp';\nexport const s = (b: Buffer) => sharp(b, { limitInputPixels: 20000000 });\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "img.py": "from PIL import Image\n\n\ndef thumb(path):\n    # if im.width > 4000: refuse\n    note = 'im.height > 3'\n    return Image.open(path)\n"
            },
            "finding",
        ),
        (
            {
                "img.js": "const sharp = require('sharp');\n// if (meta.width > 5000) throw\nconst n = 'limitInputPixels';\nexports.r = (b) => sharp(b).resize(1);\n"
            },
            "finding",
        ),
    ),
)

REQPATH = Case(
    violating=(
        (
            {
                "app.py": "import os\nfrom flask import request\n\n\ndef up():\n    f = request.files['f']\n    f.save(os.path.join('/srv/up', f.filename))\n"
            },
            "up() builds a file path from request data",
        ),
        (
            {
                "app.py": "import os\nfrom flask import request\n\n\ndef read():\n    name = request.args['name']\n    return open(os.path.join('/srv/docs', name)).read()\n"
            },
            "read() builds a file path from request data",
        ),
        (
            {
                "app.py": "from flask import Flask, send_file\n\napp = Flask(__name__)\n\n\n@app.route('/files/<name>')\ndef get(name):\n    return send_file('/srv/docs/' + name)\n"
            },
            "get() builds a file path from request data",
        ),
        (
            {
                "api.py": "from fastapi import FastAPI\nfrom fastapi.responses import FileResponse\n\napp = FastAPI()\n\n\n@app.get('/dl/{name}')\nasync def dl(name: str):\n    return FileResponse(f'/srv/{name}')\n"
            },
            "dl() builds a file path from request data",
        ),
        (
            {
                "server.js": "const fs = require('fs');\nconst path = require('path');\napp.get('/f', (req, res) => {\n  fs.readFile(path.join(DIR, req.query.name), (e, d) => res.send(d));\n});\n"
            },
            "builds a file path from request data",
        ),
        (
            {
                "server.ts": "import fs from 'fs';\napp.post('/f', (req, res) => {\n  const { name } = req.body;\n  fs.writeFileSync('/srv/' + name, req.body.data);\n  res.end();\n});\n"
            },
            "builds a file path from request data",
        ),
    ),
    clean=(
        {
            "app.py": "import os\nfrom flask import request\nfrom werkzeug.utils import secure_filename\n\n\ndef up():\n    f = request.files['f']\n    f.save(os.path.join('/srv/up', secure_filename(f.filename)))\n"
        },
        {
            "app.py": "import os\nfrom flask import request\n\n\ndef read():\n    name = os.path.basename(request.args['name'])\n    return open(os.path.join('/srv/docs', name)).read()\n"
        },
        {
            "app.py": "import uuid\nfrom flask import request\n\n\ndef up():\n    f = request.files['f']\n    f.save('/srv/up/' + uuid.uuid4().hex)\n"
        },
        {
            "app.py": "from pathlib import Path\nfrom flask import request\n\nBASE = Path('/srv/docs').resolve()\n\n\ndef read():\n    p = (BASE / request.args['n']).resolve()\n    if not p.is_relative_to(BASE):\n        raise ValueError\n    return p.read_text()\n"
        },
        {
            "server.js": "const fs = require('fs');\nconst path = require('path');\napp.get('/f', (req, res) => {\n  const name = path.basename(req.query.name);\n  fs.readFile(path.join(DIR, name), (e, d) => res.send(d));\n});\n"
        },
        {
            "server.js": "app.get('/f', (req, res) => {\n  res.sendFile(req.params.name, { root: DIR });\n});\n"
        },
        {"app.py": "from flask import request\n\n\ndef home():\n    return 'x'\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": "import os\nfrom flask import request\n\n\ndef up():\n    # use secure_filename(f.filename) here\n    f = request.files['f']\n    note = 'secure_filename basename'\n    f.save(os.path.join('/srv', f.filename))\n"
            },
            "finding",
        ),
        (
            {
                "server.js": "const fs = require('fs');\n// path.basename(req.query.name)\napp.get('/f', (req, res) => {\n  const n = 'basename sanitize';\n  fs.readFile(DIR + req.query.name, () => res.end());\n});\n"
            },
            "finding",
        ),
    ),
)

HEADER = Case(
    violating=(
        (
            {
                "dl.py": "def send(resp, name):\n    resp.headers['Content-Disposition'] = f'attachment; filename=\"{name}\"'\n    return resp\n"
            },
            "puts a variable into the Content-Disposition header",
        ),
        (
            {
                "dl.py": "def send(response, doc):\n    response['Content-Disposition'] = 'attachment; filename=' + doc.title\n    return response\n"
            },
            "puts a variable into the Content-Disposition header",
        ),
        (
            {
                "dl.py": "def send(body, name):\n    return Response(body, headers={'Content-Disposition': 'attachment; filename=%s' % name})\n"
            },
            "puts a variable into the Content-Disposition header",
        ),
        (
            {
                "dl.py": "def send(resp, name):\n    resp.headers.add('Content-Disposition', 'attachment; filename=' + name)\n"
            },
            "puts a variable into the Content-Disposition header",
        ),
        (
            {
                "dl.js": "app.get('/d', (req, res) => {\n  res.setHeader('Content-Disposition', `attachment; filename=\"${req.query.n}\"`);\n  res.end();\n});\n"
            },
            "Content-Disposition header is built from a variable",
        ),
        (
            {
                "dl.ts": "export function send(res: Res, name: string) {\n  res.set('Content-Disposition', 'attachment; filename=' + name);\n}\n"
            },
            "Content-Disposition header is built from a variable",
        ),
    ),
    clean=(
        {
            "dl.py": "from urllib.parse import quote\n\n\ndef send(resp, name):\n    resp.headers['Content-Disposition'] = \"attachment; filename*=UTF-8''\" + quote(name)\n"
        },
        {
            "dl.py": "def send(resp):\n    resp.headers['Content-Disposition'] = 'attachment; filename=\"report.csv\"'\n    return resp\n"
        },
        {
            "dl.py": "from werkzeug.utils import secure_filename\n\n\ndef send(resp, name):\n    resp.headers['Content-Disposition'] = f'attachment; filename=\"{secure_filename(name)}\"'\n"
        },
        {
            "dl.js": "app.get('/d', (req, res) => {\n  res.setHeader('Content-Disposition', 'attachment; filename=' + encodeURIComponent(req.query.n));\n  res.end();\n});\n"
        },
        {
            "dl.js": "const contentDisposition = require('content-disposition');\napp.get('/d', (req, res) => {\n  res.set('Content-Disposition', contentDisposition(req.query.n));\n});\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "dl.py": "def send(resp, name):\n    # quote(name) belongs here\n    note = 'secure_filename'\n    resp.headers['Content-Disposition'] = f'attachment; filename=\"{name}\"'\n"
            },
            "finding",
        ),
        (
            {
                "dl.js": "app.get('/d', (req, res) => {\n  // encodeURIComponent(name)\n  const n = 'basename';\n  res.setHeader('Content-Disposition', 'attachment; filename=' + req.query.n);\n});\n"
            },
            "finding",
        ),
    ),
)

CASES = {
    "asvsdupload.upload-size-limited": SIZE,
    "asvsdupload.upload-type-checked": TYPE,
    "asvsdupload.tar-extraction-filtered": TAR,
    "asvsdupload.archive-size-checked": ARCHIVE_SIZE,
    "asvsdupload.image-dimensions-limited": IMAGE,
    "asvsdupload.request-path-sanitised": REQPATH,
    "asvsdupload.download-filename-encoded": HEADER,
}
