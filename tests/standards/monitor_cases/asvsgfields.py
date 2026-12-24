"""Cases for the `asvsgfields.*` rules."""

from __future__ import annotations

from . import Case

GO = {"api.go": "package main\n\nfunc h() { json.NewEncoder(w).Encode(user) }\n"}

ALL_FIELDS = Case(
    violating=(
        (
            {
                "app/serializers.py": (
                    "from rest_framework import serializers\n\n\n"
                    "class UserSerializer(serializers.ModelSerializer):\n"
                    "    class Meta:\n        model = User\n        fields = '__all__'\n"
                )
            },
            "fields = '__all__'",
        ),
        (
            {
                "app/forms.py": (
                    "class ProfileForm(forms.ModelForm):\n    class Meta:\n"
                    "        model = Profile\n        exclude = ('owner',)\n"
                )
            },
            "exclude lists the fields to hide",
        ),
        (
            {
                "app/views.py": (
                    "from flask import jsonify\n\n\n"
                    "def show(user):\n    return jsonify(user.__dict__)\n"
                )
            },
            "__dict__",
        ),
        (
            {"app/api.py": "def show(obj):\n    return vars(obj)\n"},
            "vars(object)",
        ),
        (
            {
                "app/export.py": (
                    "from django.core import serializers\n\n"
                    "def dump(qs):\n    return serializers.serialize('json', qs)\n"
                )
            },
            "serializers.serialize() without fields=",
        ),
    ),
    clean=(
        {
            "app/serializers.py": (
                "class UserSerializer(serializers.ModelSerializer):\n"
                "    class Meta:\n        model = User\n        fields = ('id', 'name')\n"
            )
        },
        {
            "app/views.py": (
                "from flask import jsonify\n\n\n"
                "def show(user):\n    return jsonify({'id': user.id, 'name': user.name})\n"
            )
        },
        {
            "app/export.py": (
                "from django.forms.models import model_to_dict\n\n\n"
                "def dump(o):\n    return model_to_dict(o, fields=['id'])\n"
            )
        },
        {
            "app/config.py": "class Meta:\n    fields = '__all__'\n",  # not a serializer class
        },
    ),
    unsupported={
        "api.js": "export const show = (u) => res.json(u);\n",
        **GO,
    },
    masked=(
        (
            {
                "app/serializers.py": (
                    '"""Never write fields = "__all__" in a serializer Meta."""\n'
                    "# fields = '__all__'\nNOTE = \"return vars(obj)\"\n"
                    "class UserSerializer(serializers.ModelSerializer):\n"
                    "    class Meta:\n        model = User\n        fields = ['id']\n"
                )
            },
            "evidence",
        ),
    ),
)

SPLAT = Case(
    violating=(
        (
            {"app/views.py": "def new():\n    return User(**request.json)\n"},
            "binds every submitted field",
        ),
        (
            {"app/views.py": "def new():\n    return Item.objects.create(**request.POST.dict())\n"},
            "binds every submitted field",
        ),
        (
            {
                "app/views.py": (
                    "def edit(obj):\n    data = request.get_json()\n"
                    "    for k, v in data.items():\n        setattr(obj, k, v)\n"
                )
            },
            "setattr in a loop",
        ),
        (
            {
                "app/views.py": (
                    "def edit(obj):\n    for k, v in request.json.items():\n"
                    "        setattr(obj, k, v)\n"
                )
            },
            "setattr in a loop",
        ),
        (
            {
                "routes/users.js": "app.post('/u', async (req, res) => {\n  await User.create(req.body);\n});\n"  # noqa: E501
            },
            "passed whole",
        ),
        (
            {
                "routes/users.ts": "const edit = (req: Req) => {\n  Object.assign(user, req.body);\n};\n"  # noqa: E501
            },
            "passed whole",
        ),
        (
            {
                "routes/users.js": (
                    "function add(req) {\n  const data = req.body;\n"
                    "  return Model.updateOne({ id: 1 }, data);\n}\n"
                )
            },
            "passed whole",
        ),
        (
            {
                "routes/users.js": "function add(req) {\n  return new User({ ...req.body, role: 'x' });\n}\n"  # noqa: E501
            },
            "passed whole",
        ),
    ),
    clean=(
        {"app/views.py": "def new():\n    return User(name=request.json['name'])\n"},
        {"app/views.py": "def new():\n    return UserSchema(**request.json)\n"},
        {
            "routes/users.js": "async function add(req) {\n  return User.create({ name: req.body.name });\n}\n"  # noqa: E501
        },
        {
            "routes/users.js": "const p = new URLSearchParams(req.body);\nconst m = new Map(req.query);\n"  # noqa: E501
        },
        {"routes/users.ts": "const dto = new CreateUserDto(req.body);\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "routes/users.js": (
                    "// User.create(req.body)\nconst note = 'Object.assign(u, req.body)';\n"
                    "/* new User({ ...req.body }) */\nexport { note };\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/views.py": (
                    '"""User(**request.json) is the mistake."""\n'
                    "# Item.objects.create(**request.POST)\nNOTE = 'setattr loop'\n"
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsgfields.no-all-fields-serializer": ALL_FIELDS,
    "asvsgfields.no-request-body-splat": SPLAT,
}
