"""Cases for the `asvsdauthz.*` rules. Every fixture is invented."""
# ruff: noqa: E501  (each fixture is a one-line source string; breaking it would hide the file layout)
from __future__ import annotations

from . import Case

GO = {"web/handlers.go": "package web\n\nfunc Show() {}\n"}

GUARD = Case(
    violating=(
        (
            {
                "app.py": "from flask import Flask, jsonify\n\napp = Flask(__name__)\n\n\n@app.route('/admin/users')\ndef users():\n    return jsonify(list_users())\n"
            },
            "GET /admin/users: users() has no sign of an access check",
        ),
        (
            {
                "api.py": "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.delete('/items/{item_id}')\ndef remove(item_id: int):\n    drop(item_id)\n"
            },
            "DELETE /items/{item_id}",
        ),
        (
            {
                "app.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/reports', methods=['POST'])\ndef make_report():\n    return build()\n"
            },
            "POST /reports",
        ),
        (
            {"server.js": "app.get('/orders', (req, res) => {\n  res.json(allOrders());\n});\n"},
            "GET /orders: no sign of an access check",
        ),
        (
            {
                "server.ts": "router.post('/invoices', async (req, res) => {\n  res.json(await create(req.body));\n});\n"
            },
            "POST /invoices",
        ),
    ),
    clean=(
        {
            "app.py": "from flask import Flask\nfrom flask_login import login_required\n\napp = Flask(__name__)\n\n\n@app.route('/admin/users')\n@login_required\ndef users():\n    return 'x'\n"
        },
        {
            "api.py": "from fastapi import Depends, FastAPI\n\napp = FastAPI()\n\n\n@app.get('/me')\ndef me(user=Depends(get_current_user)):\n    return user\n"
        },
        {
            "app.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.before_request\ndef check():\n    if not current_user.is_authenticated:\n        abort(401)\n\n\n@app.route('/reports')\ndef reports():\n    return 'x'\n"
        },
        {
            "app.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/login', methods=['POST'])\ndef login():\n    return 'x'\n\n\n@app.get('/health')\ndef health():\n    return 'ok'\n"
        },
        {"server.js": "app.get('/orders', requireAuth, (req, res) => res.json([]));\n"},
        {"server.js": "app.use(authenticate);\napp.get('/orders', (req, res) => res.json([]));\n"},
        {
            "server.ts": "router.get('/health', (req, res) => res.send('ok'));\nrouter.post('/x', passport.authenticate('jwt'), (req, res) => res.end());\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": "from flask import Flask\n\napp = Flask(__name__)\n# @login_required\nNOTE = 'login_required, permission'\n\n\n@app.route('/reports')\ndef reports():\n    return 'x'\n"
            },
            "finding",
        ),
        (
            {
                "server.js": "// app.use(authenticate);\nconst note = 'requireAuth';\napp.get('/orders', (req, res) => res.json([]));\n"
            },
            "finding",
        ),
    ),
)

LOOKUP = Case(
    violating=(
        (
            {
                "app.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/docs/<int:doc_id>')\ndef show(doc_id):\n    doc = Doc.query.get_or_404(doc_id)\n    return render(doc)\n"
            },
            "show() loads an object by the id in the URL",
        ),
        (
            {
                "api.py": "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/orders/{order_id}')\ndef get(order_id: int):\n    return db.query(Order).filter(Order.id == order_id).first()\n"
            },
            "get() loads an object by the id in the URL",
        ),
        (
            {
                "app.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.delete('/notes/<note_id>')\ndef rm(note_id):\n    Note.objects.get(pk=note_id).delete()\n    return ''\n"
            },
            "rm() loads an object by the id in the URL",
        ),
        (
            {
                "server.js": "app.get('/orders/:orderId', async (req, res) => {\n  const o = await Order.findById(req.params.orderId);\n  res.json(o);\n});\n"
            },
            "loads an object by the id in the URL",
        ),
        (
            {
                "server.ts": "router.delete('/notes/:id', async (req, res) => {\n  await Note.destroy({ where: { id: req.params.id } });\n  res.end();\n});\n"
            },
            "loads an object by the id in the URL",
        ),
    ),
    clean=(
        {
            "app.py": "from flask import Flask, abort\n\napp = Flask(__name__)\n\n\n@app.route('/docs/<int:doc_id>')\ndef show(doc_id):\n    doc = Doc.query.get_or_404(doc_id)\n    if doc.owner_id != current_user.id:\n        abort(403)\n    return render(doc)\n"
        },
        {
            "api.py": "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/orders/{order_id}')\ndef get(order_id: int, user=Depends(get_current_user)):\n    return db.query(Order).filter(Order.id == order_id, Order.user_id == user.id).first()\n"
        },
        {
            "app.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.get('/notes/<note_id>')\ndef note(note_id):\n    n = Note.objects.get(pk=note_id)\n    authorize(g.user, n)\n    return n\n"
        },
        {
            "server.js": "app.get('/orders/:id', async (req, res) => {\n  const o = await Order.findOne({ _id: req.params.id, userId: req.user.id });\n  res.json(o);\n});\n"
        },
        {
            "server.ts": "router.get('/notes/:noteId', async (req, res) => {\n  const n = await Note.findById(req.params.noteId);\n  if (!can(req.session, 'read', n)) return res.sendStatus(404);\n  res.json(n);\n});\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/docs/<int:doc_id>')\ndef show(doc_id):\n    # check doc.owner_id == current_user.id\n    note = 'tenant permission'\n    return Doc.query.get_or_404(doc_id)\n"
            },
            "finding",
        ),
        (
            {
                "server.js": "app.get('/orders/:id', async (req, res) => {\n  // if (order.userId !== req.user.id) deny\n  const n = 'owner tenant';\n  res.json(await Order.findById(req.params.id));\n});\n"
            },
            "finding",
        ),
    ),
)

MASS = Case(
    violating=(
        (
            {
                "app.py": "from flask import request\n\n\ndef make():\n    user = User(**request.json)\n    db.add(user)\n"
            },
            "make() copies request data into an object",
        ),
        (
            {
                "app.py": "from flask import request\n\n\ndef make():\n    data = request.get_json()\n    item = Item(**data)\n    return item\n"
            },
            "make() copies request data",
        ),
        (
            {
                "app.py": "from flask import request\n\n\ndef edit(item):\n    for k, v in request.form.items():\n        setattr(item, k, v)\n"
            },
            "edit() copies request data",
        ),
        (
            {
                "views.py": "from django.http import JsonResponse\n\n\ndef make(request):\n    return Profile.objects.create(**request.POST.dict())\n"
            },
            "make() copies request data",
        ),
        (
            {
                "server.js": "app.post('/users', async (req, res) => {\n  res.json(await User.create(req.body));\n});\n"
            },
            "create() is given the whole request body",
        ),
        (
            {
                "server.js": "app.put('/u/:id', (req, res) => {\n  Object.assign(req.user, req.body);\n  res.end();\n});\n"
            },
            "assign() is given the whole request body",
        ),
        (
            {
                "server.ts": "router.post('/u', async (req, res) => {\n  const u = new User(req.body);\n  await u.save();\n});\n"
            },
            "a model is built from the whole request body",
        ),
    ),
    clean=(
        {
            "app.py": "from flask import request\n\n\ndef make():\n    data = request.get_json()\n    user = User(name=data['name'])\n    return user\n"
        },
        {
            "app.py": "from flask import request\n\nALLOWED = ('name', 'bio')\n\n\ndef edit(item):\n    for k, v in request.form.items():\n        if k in ALLOWED:\n            setattr(item, k, v)\n"
        },
        {
            "app.py": "from flask import request\n\n\ndef make():\n    data = schema.load(request.json)\n    return User(**data)\n"
        },
        {
            "server.js": "app.post('/users', async (req, res) => {\n  res.json(await User.create({ name: req.body.name }));\n});\n"
        },
        {
            "server.js": "app.post('/users', async (req, res) => {\n  res.json(await User.create(pick(req.body, ['name'])));\n});\n"
        },
        {
            "server.ts": "router.post('/u', async (req, res) => {\n  const body = userSchema.parse(req.body);\n  res.json(await User.create(req.body));\n});\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": "from flask import request\n\n\ndef make():\n    # only allowed fields should be copied: schema validate\n    note = 'allowed pick schema'\n    return User(**request.json)\n"
            },
            "finding",
        ),
        (
            {
                "server.js": "app.post('/users', async (req, res) => {\n  // pick(req.body, ['name']) and schema validate\n  const n = 'allowed pick';\n  res.json(await User.create(req.body));\n});\n"
            },
            "finding",
        ),
    ),
)

CASES = {
    "asvsdauthz.routes-guarded": GUARD,
    "asvsdauthz.object-lookup-owner-checked": LOOKUP,
    "asvsdauthz.no-mass-assignment": MASS,
}
