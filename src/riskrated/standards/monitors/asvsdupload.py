"""Rules about uploaded files, archive extraction, file paths and download headers.

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed), except the archive rules, which
read Python only (the standard `tarfile`, `zipfile` and `shutil` modules). The rules match names:
`request.files`, `multer`, `extractall`, `Content-Disposition`. They do not follow data across
functions or files. A project with no upload, archive or download code of the kind a rule looks for
gets `unavailable`, never `evidence`.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_d import (
    JsIndex,
    js_imports,
    js_index,
    norm,
    py_callee,
    py_dotted,
    py_imports,
    py_is_web,
    py_key_words,
    py_outer_functions,
    py_routes,
    py_str,
)

LANGS = ("python", "javascript", "typescript")
PY = ("python",)

_BLIND = (
    "It matches names, not data flow, in the files it can read: code in other languages, a helper "
    "in another file, a value passed through several variables, and a control applied by a proxy "
    "or framework setting are not seen."
)

_Func = ast.FunctionDef | ast.AsyncFunctionDef


def _words_rx(pattern: str) -> re.Pattern[str]:
    """A pattern for normalised words (lower case, no underscores): write names as in code."""
    return re.compile(pattern.replace("_?", "").replace("_", ""), re.I)


def _readable(scan: Scan) -> list[SourceFile]:
    files = [f for f in scan.files if f.tree is not None or f.lexed is not None]
    if not files:
        raise NotApplicable("no Python or JavaScript/TypeScript source to read")
    return files


def _py_files(scan: Scan) -> list[SourceFile]:
    files = [f for f in scan.files if f.tree is not None]
    if not files:
        raise NotApplicable("no Python source to read")
    return files


# --------------------------------------------------------------------------- upload handling

_UPLOAD_PY_NAMES = frozenset({"uploadfile", "filefield", "imagefield", "multipartparser"})
_UPLOAD_JS_MODULES = frozenset(
    {
        "multer",
        "busboy",
        "formidable",
        "express-fileupload",
        "multiparty",
        "@fastify/multipart",
        "fastify-multipart",
        "koa-body",
        "koa-multer",
        "@koa/multer",
        "connect-multiparty",
        "multer-s3",
    }
)
_UPLOAD_JS_ACCESS = re.compile(
    r"\breq\s*\.\s*files?\b|\.\s*originalname\b|\bmulter\s*\(|\bbusboy\s*\("
)


def _py_handles_upload(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and n.attr in ("files", "FILES"):
            if isinstance(n.value, ast.Name) and n.value.id in ("request", "req"):
                return True
            if isinstance(n.value, ast.Attribute) and n.value.attr == "request":
                return True
        if isinstance(n, ast.Name) and norm(n.id) in _UPLOAD_PY_NAMES:
            return True
        if isinstance(n, ast.Attribute) and norm(n.attr) in _UPLOAD_PY_NAMES:
            return True
    return False


def _js_handles_upload(f: SourceFile) -> bool:
    assert f.lexed is not None
    if any(m in _UPLOAD_JS_MODULES for m, _ in js_imports(f.lexed).values()):
        return True
    return bool(_UPLOAD_JS_ACCESS.search(f.lexed.code))


# --------------------------------------------------------------------------- 1. upload size limit

_SIZE_NAMES = re.compile(
    r"^(maxcontentlength|datauploadmaxmemorysize|fileuploadmaxmemorysize|\w*maxuploadsize|\w*maxfilesize|"
    r"maxfilesizebytes|filesizelimit|filesize|uploadsizelimit|uploadlimit|maxbodysize|bodylimit|maxbytes|"
    r"maxsize|sizelimit|contentlength|contentlengthrange|maxrequestsize|maxrequestbodysize|maxfieldsize|"
    r"maxuploadbytes|maxpayloadsize|maxbodylength|maxbodybytes)$"
)
_SIZE_ATTRS = frozenset({"size", "content_length", "contentlength", "file_size"})
_JS_SIZE_CHECK = re.compile(
    r"\.\s*(?:size|length|byteLength)\s*(?:>|<|>=|<=)|(?:>|<|>=|<=)\s*[\w$.]*\.\s*(?:size|length)\b|"
    r"limits?\s*:\s*\{[^}]*(?:fileSize|files|fieldSize)|\bfileSize\b|\bmaxFileSize\b|\bfileSizeLimit\b|"
    r"\bbodyLimit\b|\bcontent-length\b"
)


def _py_size_limited(tree: ast.Module) -> bool:
    if any(_SIZE_NAMES.match(w) for w in py_key_words(tree)):
        return True
    for n in ast.walk(tree):
        if isinstance(n, ast.Compare):
            for side in (n.left, *n.comparators):
                if isinstance(side, ast.Attribute) and side.attr in _SIZE_ATTRS:
                    return True
    return False


def _upload_size(scan: Scan) -> Iterable[Finding]:
    handled: tuple[str, int] | None = None
    limited = False
    for f in _readable(scan):
        if f.tree is not None:
            if py_is_web(f.tree) and _py_handles_upload(f.tree) and handled is None:
                handled = (f.path, 1)
            if _py_size_limited(f.tree):
                limited = True
        elif f.lexed is not None:
            if _js_handles_upload(f) and handled is None:
                handled = (f.path, 1)
            if _JS_SIZE_CHECK.search(f.lexed.code) or any(
                _SIZE_NAMES.match(norm(w)) for w in re.findall(r"[A-Za-z_$][\w$]*", f.lexed.code)
            ):
                limited = True
    if handled is None:
        raise NotApplicable(
            "no code that receives an uploaded file was found in the readable source"
        )
    if not limited:
        yield Finding(
            handled[0],
            handled[1],
            "code receives uploaded files but no size limit is named in the readable source "
            "(no MAX_CONTENT_LENGTH-style setting, limits.fileSize option or size comparison)",
        )


# --------------------------------------------------------------------------- 2. upload type check

_TYPE_CHECK = re.compile(
    r"^(allow\w*|\w*allowed\w*|extension\w*|splitext|endswith|suffix|suffixes|mimetype|contenttype|magic|"
    r"imghdr|filetype|guesstype|fromfile|frombuffer|frombytes|whitelist|filefilter|accept|detect\w*|"
    r"sniff\w*|verify|puremagic|\w*mimetypes?|fileextension|ext)$"
)


def _py_upload_type(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    if not py_is_web(f.tree):
        return
    for fn in py_outer_functions(f.tree):
        if not _py_handles_upload(fn):
            continue
        words = py_key_words(fn)
        if not any(_TYPE_CHECK.match(w) for w in words):
            yield Finding(
                f.path,
                fn.lineno,
                f"{fn.name}() receives an uploaded file but does not check its extension, "
                "content type or content (no allow list, splitext, mimetype or magic-number check)",
            )


def _js_upload_type(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    if not _js_handles_upload(f):
        return
    code = f.lexed.code
    words = {norm(w) for w in re.findall(r"[A-Za-z_$][\w$]*", code)}
    if not any(_TYPE_CHECK.match(w) for w in words):
        m = _UPLOAD_JS_ACCESS.search(code)
        off = m.start() if m else 0
        yield Finding(
            f.path,
            f.lexed.line_of(off),
            "code receives uploaded files but nowhere in the file checks their extension, content "
            "type or content (no fileFilter, mimetype, extension or magic-number check)",
        )


def _upload_type(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _readable(scan):
        if f.tree is not None:
            if py_is_web(f.tree) and _py_handles_upload(f.tree):
                seen = True
            yield from _py_upload_type(f)
        elif f.lexed is not None:
            if _js_handles_upload(f):
                seen = True
            yield from _js_upload_type(f)
    if not seen:
        raise NotApplicable(
            "no code that receives an uploaded file was found in the readable source"
        )


# --------------------------------------------------------------------------- 3. tar extraction

_PATH_CHECK = _words_rx(
    r"^(commonpath|realpath|is_relative_to|relative_to|issym|islnk|issafe|issafemember|safemembers|"
    r"safeextract|safe_extract|safetar|safeextractall|sanitize\w*|samefile|isabs|abspath|isreg|isdir|"
    r"isfile|validmember|validatemember|checkmember|filtermembers|safefilter|extractionfilter|"
    r"datafilter|tarfilter)$"
)


def _tar_kinds(tree: ast.Module, imports: dict[str, str]) -> dict[str, str]:
    """Names bound to a tar or zip archive object: `x = tarfile.open(...)`, `with ... as x`."""
    kinds: dict[str, str] = {}

    def kind_of(call: ast.AST) -> str:
        if not isinstance(call, ast.Call):
            return ""
        d = py_dotted(call.func, imports)
        if d in ("tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open"):
            return "tar"
        if d in ("zipfile.ZipFile", "zipfile.PyZipFile"):
            return "zip"
        return ""

    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and kind_of(n.value):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    kinds[t.id] = kind_of(n.value)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                k = kind_of(item.context_expr)
                if k and isinstance(item.optional_vars, ast.Name):
                    kinds[item.optional_vars.id] = k
    return kinds


def _extractions(tree: ast.Module) -> Iterator[tuple[ast.Call, str, _Func | None]]:
    """Each extraction call as (call, "tar" | "zip" | "any", the function it sits in)."""
    imports = py_imports(tree)
    kinds = _tar_kinds(tree, imports)
    funcs = py_outer_functions(tree)

    def owner(line: int) -> _Func | None:
        for fn in funcs:
            if fn.lineno <= line <= (fn.end_lineno or fn.lineno):
                return fn
        return None

    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        d = py_dotted(n.func, imports)
        if d == "shutil.unpack_archive":
            yield n, "any", owner(n.lineno)
        elif isinstance(n.func, ast.Attribute) and n.func.attr in ("extractall", "extract"):
            recv = n.func.value
            kind = kinds.get(recv.id, "") if isinstance(recv, ast.Name) else ""
            if not kind and isinstance(recv, ast.Call):
                kind = {"tarfile.open": "tar", "zipfile.ZipFile": "zip"}.get(
                    py_dotted(recv.func, imports), ""
                )
            if kind:
                yield n, kind, owner(n.lineno)


def _filtered(call: ast.Call) -> bool:
    for k in call.keywords:
        if k.arg == "filter":
            return not (
                isinstance(k.value, ast.Constant) and k.value.value in ("fully_trusted", None)
            )
        if k.arg == "members":
            return not (isinstance(k.value, ast.Constant) and k.value.value is None)
    return False


def _tar_safe(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _py_files(scan):
        assert f.tree is not None
        defaults = any(
            isinstance(n, ast.Attribute) and n.attr == "extraction_filter" for n in ast.walk(f.tree)
        )
        for call, kind, fn in _extractions(f.tree):
            seen = True
            if kind == "zip":
                continue  # Python's zipfile drops absolute and `..` path parts itself
            if defaults or _filtered(call):
                continue
            words = py_key_words(fn if fn is not None else f.tree)
            if any(_PATH_CHECK.match(w) for w in words):
                continue
            yield Finding(
                f.path,
                call.lineno,
                f"{py_callee(call)}() unpacks a tar archive with no filter= argument and no member "
                "path or link check in the same function",
            )
    if not seen:
        raise NotApplicable(
            "no tar or zip archive extraction was found in the readable Python source"
        )


# --- 4. archive size checked

_SIZE_WORDS = frozenset({"file_size", "size", "compress_size", "st_size"})


def _size_compared(fn: ast.AST) -> bool:
    for n in ast.walk(fn):
        if not isinstance(n, ast.Compare):
            continue
        for side in (n.left, *n.comparators):
            for m in ast.walk(side):
                if isinstance(m, ast.Attribute) and m.attr in _SIZE_WORDS:
                    return True
                if isinstance(m, ast.Name) and norm(m.id) in (
                    "totalsize",
                    "totaluncompressed",
                    "uncompressedsize",
                    "total",
                ):
                    return True
                if (
                    isinstance(m, ast.Call)
                    and isinstance(m.func, ast.Name)
                    and m.func.id == "len"
                    and m.args
                    and isinstance(m.args[0], ast.Call)
                    and py_callee(m.args[0]) in ("getmembers", "infolist", "namelist", "getnames")
                ):
                    return True
    return False


def _archive_size(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _py_files(scan):
        assert f.tree is not None
        for call, _kind, fn in _extractions(f.tree):
            seen = True
            if _size_compared(fn if fn is not None else f.tree):
                continue
            yield Finding(
                f.path,
                call.lineno,
                f"{py_callee(call)}() unpacks an archive and the function compares no member size, "
                "total size or member count against a limit",
            )
    if not seen:
        raise NotApplicable("no archive extraction was found in the readable Python source")


# --------------------------------------------------------------------------- 5. image dimensions

_JS_IMAGE_MODULES = frozenset(
    {"sharp", "jimp", "canvas", "@napi-rs/canvas", "gm", "image-size", "pngjs"}
)
_JS_DIM_CHECK = re.compile(
    r"\b(?:width|height)\s*(?:>|<|>=|<=)|(?:>|<|>=|<=)\s*[\w$.]*\.\s*(?:width|height)\b|limitInputPixels|"
    r"\bmaxPixels\b|\bMAX_PIXELS\b|\bmaxWidth\b|\bmaxHeight\b"
)


def _py_image_dims(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    if not any(o == "PIL" or o.startswith("PIL.") for o in imports.values()):
        return
    module_limit = any(
        isinstance(n, ast.Attribute)
        and n.attr == "MAX_IMAGE_PIXELS"
        and isinstance(n.ctx, ast.Store)
        for n in ast.walk(f.tree)
    )
    for fn in py_outer_functions(f.tree):
        opens = [
            n
            for n in ast.walk(fn)
            if isinstance(n, ast.Call)
            and py_dotted(n.func, imports) in ("PIL.Image.open", "Image.open")
        ]
        if not opens:
            continue
        ok = module_limit
        for n in ast.walk(fn):
            if isinstance(n, ast.Compare):
                for side in (n.left, *n.comparators):
                    for m in ast.walk(side):
                        if isinstance(m, ast.Attribute) and m.attr in ("width", "height", "size"):
                            ok = True
                        if isinstance(m, ast.Name) and norm(m.id) in (
                            "width",
                            "height",
                            "w",
                            "h",
                            "maxpixels",
                            "maxwidth",
                            "maxheight",
                        ):
                            ok = True
        if not ok:
            yield Finding(
                f.path,
                opens[0].lineno,
                f"{fn.name}() opens an image and compares no width, height or pixel count against "
                f"a limit",
            )


def _js_image_dims(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    mods = {m for m, _ in js_imports(f.lexed).values()}
    if not mods & _JS_IMAGE_MODULES:
        return
    if not _JS_DIM_CHECK.search(f.lexed.code):
        yield Finding(
            f.path,
            1,
            "the file processes images but compares no width, height or pixel count against a "
            "limit "
            "and sets no limitInputPixels option",
        )


def _image_dims(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _readable(scan):
        if f.tree is not None:
            imports = py_imports(f.tree)
            if any(o == "PIL" or o.startswith("PIL.") for o in imports.values()):
                seen = True
            yield from _py_image_dims(f)
        elif f.lexed is not None:
            if {m for m, _ in js_imports(f.lexed).values()} & _JS_IMAGE_MODULES:
                seen = True
            yield from _js_image_dims(f)
    if not seen:
        raise NotApplicable(
            "no image-processing library (Pillow, sharp, jimp) is imported in the readable source"
        )


# --- 6. request data in file paths

_REQ_ROOTS = frozenset({"request", "req"})
_REQ_ATTRS = frozenset(
    {
        "args",
        "form",
        "values",
        "json",
        "files",
        "data",
        "view_args",
        "GET",
        "POST",
        "FILES",
        "query_params",
        "path_params",
        "cookies",
        "get_json",
        "match_info",
        "rel_url",
        "params",
        "query",
        "body",
    }
)
_PATH_SINK_DOTTED = frozenset(
    {
        "os.path.join",
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.listdir",
        "os.mkdir",
        "os.makedirs",
        "os.rmdir",
        "os.stat",
        "os.path.exists",
        "os.path.isfile",
        "os.path.isdir",
        "os.scandir",
        "shutil.copy",
        "shutil.copyfile",
        "shutil.move",
        "shutil.rmtree",
        "shutil.copytree",
        "pathlib.Path",
        "pathlib.PurePath",
        "os.walk",
        "os.open",
    }
)
_PATH_SINK_NAMES = frozenset(
    {"open", "send_file", "FileResponse", "Path", "send_from_directory_unsafe"}
)
_PATH_SINK_ATTRS = frozenset(
    {"save", "read_text", "write_text", "read_bytes", "write_bytes", "open"}
)
_PATH_CLEAN = _words_rx(
    r"^(secure_?filename|basename|realpath|commonpath|is_relative_to|relative_to|safe_?join|sanitize\w*|"
    r"sanitise\w*|uuid\w*|slugify|safe_?path|valid\w*path|validate\w*|samefile|get_valid_filename|"
    r"normalize_?filename|hexdigest|token_hex|token_urlsafe)$"
)


def _is_request_expr(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if (
            isinstance(n, ast.Attribute)
            and n.attr in _REQ_ATTRS
            and isinstance(n.value, (ast.Name, ast.Attribute))
        ):
            base = n.value
            if isinstance(base, ast.Name) and base.id in _REQ_ROOTS:
                return True
            if isinstance(base, ast.Attribute) and base.attr in _REQ_ROOTS:
                return True
        if isinstance(n, ast.Attribute) and n.attr == "filename":
            return True
    return False


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _route_params(fn: _Func, path: str) -> set[str]:
    named = set(re.findall(r"[<{](?:\w+:)?(\w+)[>}]", path))
    return {a.arg for a in [*fn.args.args, *fn.args.kwonlyargs] if a.arg in named}


def _py_request_paths(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    if not py_is_web(f.tree):
        return
    imports = py_imports(f.tree)
    routed = {id(r.func): r for r in py_routes(f.tree)}
    for fn in py_outer_functions(f.tree):
        tainted: set[str] = set()
        route = routed.get(id(fn))
        if route is not None:
            tainted |= _route_params(fn, route.path)
        assigns = [
            n for n in ast.walk(fn) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))
        ]
        for _ in range(3):
            for a in assigns:
                value = a.value
                if value is None:
                    continue
                if _is_request_expr(value) or _names_in(value) & tainted:
                    targets = a.targets if isinstance(a, ast.Assign) else [a.target]
                    for t in targets:
                        for n in ast.walk(t):
                            if isinstance(n, ast.Name):
                                tainted.add(n.id)
        sinks: list[ast.Call] = []
        for n in ast.walk(fn):
            if not isinstance(n, ast.Call):
                continue
            d = py_dotted(n.func, imports)
            is_sink = (
                d in _PATH_SINK_DOTTED
                or (isinstance(n.func, ast.Name) and n.func.id in _PATH_SINK_NAMES)
                or (isinstance(n.func, ast.Attribute) and n.func.attr in _PATH_SINK_ATTRS)
            )
            if not is_sink:
                continue
            args = [*n.args, *(k.value for k in n.keywords)]
            if (
                isinstance(n.func, ast.Attribute)
                and n.func.attr in _PATH_SINK_ATTRS
                and n.func.attr != "save"
            ):
                args.append(n.func.value)
            if any(_is_request_expr(a) or _names_in(a) & tainted for a in args):
                sinks.append(n)
        if not sinks:
            continue
        if any(_PATH_CLEAN.match(w) for w in py_key_words(fn)):
            continue
        if {"resolve", "abspath"} & {w for w in py_key_words(fn)} and {
            "startswith",
            "parents",
        } & py_key_words(fn):
            continue
        n = sinks[0]
        yield Finding(
            f.path,
            n.lineno,
            f"{fn.name}() builds a file path from request data ({py_callee(n)}() call) with no "
            "secure_filename, basename, resolved-prefix or generated-name step in the function",
        )


_JS_SINK = re.compile(
    r"(?:^|\.)(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|appendFile|"
    r"unlink|unlinkSync|rm|rmSync|rename|renameSync|mkdir|mkdirSync|readdir|readdirSync|stat|statSync|"
    r"access|existsSync|copyFile|copyFileSync|sendFile|download|mv|join|resolve)\Z"
)
_JS_SINK_OK_RECEIVER = re.compile(
    r"(?:^|\.)(?:fs|fsp|promises|path|res|response|file|files|f|reply)\Z|\bfs\b|\bpath\b|\bres\b"
)
_JS_REQ = re.compile(
    r"\b(?:req|request)\s*\.\s*(?:params|query|body|file|files)\b|\.\s*originalname\b|\breq\s*\.\s*file\s*\.\s*filename\b"
)
_JS_CLEAN = re.compile(
    r"\bbasename\s*\(|\bsanitize\w*|\bsanitise\w*|\bsafeJoin\b|\brealpath\w*|\buuid\w*|\bnanoid\b|\brandomBytes\b|"
    r"\brandomUUID\b|\bslugify\b|\.\s*startsWith\s*\(|\bisSubPath\b|\bisInside\b|\bpath\s*\.\s*relative\s*\(|"
    r"\broot\s*:|\bsecureFilename\b",
    re.I,
)
_JS_TAINT_DECL = re.compile(
    r"(?:const|let|var)\s+(?:\{([^}=]*)\}|([A-Za-z_$][\w$]*))\s*=\s*[^;]*?\b(?:req|request)\s*\.\s*(?:params|query|body|file|files)\b"
)


def _js_request_paths(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    code = f.lexed.code
    if not _JS_REQ.search(code):
        return
    idx = js_index(f.lexed)
    seen: set[tuple[int, int]] = set()
    for call in idx.calls:
        if not _JS_SINK.search(call.name):
            continue
        if call.last in (
            "join",
            "resolve",
            "stat",
            "access",
            "mv",
            "download",
            "rm",
            "rename",
        ) and not _JS_SINK_OK_RECEIVER.search(call.receiver):
            continue
        fn = idx.innermost(call.start)
        outer = idx.outermost(call.start)
        lo, hi = (outer.start, outer.end) if outer else (0, len(code))
        if fn is None:
            continue
        scope_text = code[lo:hi]
        args_text = code[call.open + 1 : call.close] if call.close > 0 else ""
        tainted = set()
        for m in _JS_TAINT_DECL.finditer(scope_text):
            names = m.group(1) or m.group(2) or ""
            for part in names.split(","):
                part = part.split(":")[-1].strip()
                if part:
                    tainted.add(part)
        direct = bool(_JS_REQ.search(args_text))
        via = any(re.search(rf"(?<![\w$.]){re.escape(t)}(?![\w$])", args_text) for t in tainted)
        if not (direct or via):
            continue
        if _JS_CLEAN.search(scope_text):
            continue
        if (lo, hi) in seen:
            continue
        seen.add((lo, hi))
        yield Finding(
            f.path,
            f.lexed.line_of(call.start),
            f"{call.name}() builds a file path from request data with no basename, sanitiser, "
            "generated name or resolved-prefix check in the same function",
        )


def _request_paths(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _readable(scan):
        if f.tree is not None:
            seen = seen or py_is_web(f.tree)
            yield from _py_request_paths(f)
        elif f.lexed is not None:
            seen = True
            yield from _js_request_paths(f)
    if not seen:
        raise NotApplicable("no Python or JavaScript/TypeScript source to read")


# --- 7. download filename header

_HEADER_CLEAN = _words_rx(
    r"^(secure_?filename|quote|quote_?plus|url_?quote|urlquote|basename|sanitize\w*|sanitise\w*|slugify|"
    r"rfc5987\w*|rfc2231\w*|encode_?rfc2231|iri_to_uri|urlencode|get_valid_filename|"
    r"escape_?filename|safe_?filename|uuid\w*)$"
)
_CD_KEY = "contentdisposition"


def _dynamic(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return False
    return any(
        isinstance(n, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) for n in ast.walk(node)
    )


def _cd_values(fn: ast.AST) -> Iterator[tuple[int, ast.AST]]:
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Subscript) and norm(py_str(t.slice) or "") == _CD_KEY:
                    yield n.lineno, n.value
        elif isinstance(n, ast.Dict):
            for k, v in zip(n.keys, n.values, strict=True):
                if norm(py_str(k) or "") == _CD_KEY:
                    yield v.lineno, v
        elif isinstance(n, ast.Call) and len(n.args) >= 2:
            if norm(py_str(n.args[0]) or "") == _CD_KEY and py_callee(n) in (
                "add",
                "add_header",
                "set",
                "setdefault",
                "set_header",
                "append",
                "header",
                "__setitem__",
                "setHeader",
            ):
                yield n.lineno, n.args[1]


def _py_download_header(f: SourceFile) -> Iterator[Finding]:
    assert f.tree is not None
    scopes: list[ast.AST] = [*py_outer_functions(f.tree)]
    module_level = ast.Module(
        body=[
            s
            for s in f.tree.body
            if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ],
        type_ignores=[],
    )
    scopes.append(module_level)
    for scope in scopes:
        for line, value in _cd_values(scope):
            if not _dynamic(value):
                continue
            if any(_HEADER_CLEAN.match(w) for w in py_key_words(scope)):
                continue
            name = getattr(scope, "name", "module")
            yield Finding(
                f.path,
                line,
                f"{name}() puts a variable into the Content-Disposition header with no quoting, "
                "secure_filename or encoding step in the function",
            )


_JS_HEADER_CALL = re.compile(
    r"(?:^|\.)(?:setHeader|set|header|append|writeHead|attachment_header)\Z"
)
_JS_HEADER_CLEAN = re.compile(
    r"encodeURIComponent|encodeURI\b|\bbasename\s*\(|\bsanitize\w*|\bsanitise\w*|\bslugify\b|\bcontentDisposition\b|"
    r"\bcontent-disposition\b|\bsecureFilename\b|\buuid\w*",
    re.I,
)


def _js_download_header(f: SourceFile) -> Iterator[Finding]:
    assert f.lexed is not None
    lexed = f.lexed
    if not any(norm(s.value) == _CD_KEY for s in lexed.strings if s.kind != "regex"):
        return
    idx: JsIndex = js_index(lexed)
    for call in idx.calls:
        if not _JS_HEADER_CALL.search(call.name):
            continue
        spans = idx.args(call)
        if not spans:
            continue
        keys = [s for s in lexed.strings_between(call.open, call.close) if norm(s.value) == _CD_KEY]
        if not keys:
            continue
        text = lexed.code[call.open + 1 : call.close]
        dynamic_template = any(
            s.interpolated
            for s in lexed.strings_between(call.open, call.close)
            if s.kind == "template"
        )
        concat = bool(re.search(r"['\"`]\s*\+|\+\s*['\"`]", text)) or "+" in text.replace("++", "")
        if not (dynamic_template or concat):
            continue
        outer = idx.outermost(call.start)
        lo, hi = (outer.start, outer.end) if outer else (0, len(lexed.code))
        if _JS_HEADER_CLEAN.search(lexed.code[lo:hi]):
            continue
        yield Finding(
            f.path,
            lexed.line_of(call.start),
            "a Content-Disposition header is built from a variable with no encodeURIComponent, "
            "basename, sanitiser or content-disposition package in the function",
        )


def _download_header(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _readable(scan):
        if f.tree is not None:
            if any(
                norm(py_str(n) or "") == _CD_KEY
                for n in ast.walk(f.tree)
                if isinstance(n, ast.Constant)
            ):
                seen = True
            yield from _py_download_header(f)
        elif f.lexed is not None:
            if any(norm(s.value) == _CD_KEY for s in f.lexed.strings if s.kind != "regex"):
                seen = True
            yield from _js_download_header(f)
    if not seen:
        raise NotApplicable("no Content-Disposition header was found in the readable source")


# --------------------------------------------------------------------------- registry

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsdupload.upload-size-limited",
        title="Code that receives uploaded files names a size limit",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_upload_size,
        blind_spots=(
            "Finds upload handling (request.files, UploadFile, FileField, multer, busboy, "
            "formidable) "
            "and a limit setting or size comparison anywhere in the readable source. It does not "
            "read proxy or web-server configuration (client_max_body_size and similar), where the "
            "limit often lives, does not judge the value, and does not tie the limit to the upload "
            "route. " + _BLIND
        ),
        remedy=(
            "Set a maximum request or file size where uploads are received (MAX_CONTENT_LENGTH, "
            "limits.fileSize)."
        ),
    ),
    Rule(
        id="asvsdupload.upload-type-checked",
        title=(
            "Functions that receive an uploaded file check its extension, content type or content"
        ),
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_upload_type,
        blind_spots=(
            "Looks in each upload-handling Python function (or JavaScript file) for an allow list, "
            "splitext, endswith, mimetype, content_type, magic-number or fileFilter name. It does "
            "not see whether the check rejects, whether it compares the file's content or only the "
            "client-sent name or type, or a check made in another function. " + _BLIND
        ),
        remedy=(
            "Check the extension against an allow list and the content against its magic number "
            "before accepting a file."
        ),
    ),
    Rule(
        id="asvsdupload.tar-extraction-filtered",
        title="Tar archives are unpacked with an extraction filter or a member path and link check",
        kind=KIND_SOURCE,
        languages=PY,
        detect=_tar_safe,
        blind_spots=(
            "Python only: tarfile extract and extractall, and shutil.unpack_archive. A call is "
            "accepted when it passes filter= (other than fully_trusted) or members=, or the "
            "function "
            "names a path or link check (commonpath, realpath, is_relative_to, issym, islnk). A "
            "name does not prove the check is correct, and a path check alone does not stop links. "
            "Zip extraction is not flagged: Python's zipfile drops absolute and '..' parts itself. "
            "Archive handling in other languages and in subprocess calls to tar or unzip is not "
            "seen."
        ),
        remedy=(
            "Pass filter='data' to extractall, or check every member's resolved path and refuse "
            "links."
        ),
    ),
    Rule(
        id="asvsdupload.archive-size-checked",
        title="Functions that unpack an archive compare member sizes or counts against a limit",
        kind=KIND_SOURCE,
        languages=PY,
        detect=_archive_size,
        blind_spots=(
            "Python only: tarfile, zipfile and shutil.unpack_archive. It looks for a comparison on "
            "file_size, size, a running total or len(members) in the same function. It cannot tell "
            "whether the comparison happens before extraction, covers the total or is against a "
            "sensible limit, and does not see limits applied in a wrapper in another file."
        ),
        remedy=(
            "Sum the declared member sizes and count members, and refuse the archive over a "
            "limit, before extracting."
        ),
    ),
    Rule(
        id="asvsdupload.image-dimensions-limited",
        title="Code that opens an uploaded image compares its dimensions against a limit",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_image_dims,
        blind_spots=(
            "Finds Pillow Image.open in a function (or a sharp, jimp or canvas import) and a "
            "comparison on width, height or size, a MAX_IMAGE_PIXELS assignment or a "
            "limitInputPixels "
            "option. Pillow's own decompression-bomb guard exists by default and is not counted. "
            "It does not tie the image to an upload or judge the limit. " + _BLIND
        ),
        remedy=(
            "Read the image header, compare width and height against a maximum, and refuse before "
            "decoding the pixels."
        ),
    ),
    Rule(
        id="asvsdupload.request-path-sanitised",
        title="File paths are not built from request data without a sanitising step",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_request_paths,
        blind_spots=(
            "Follows request data (request.args, form, json, view arguments, a route parameter, an "
            "uploaded file's filename) through plain assignments in one Python function, or a "
            "req.* "
            "read in one JavaScript function, into file open, join, send and save calls, and "
            "accepts "
            "a secure_filename, basename, resolve-and-startswith, relative_to, uuid or similar "
            "step anywhere in that function. It does not check the step is applied to that value "
            "or is correct, and a path from a database or another function is not seen. " + _BLIND
        ),
        remedy=(
            "Use secure_filename or basename on client-supplied names, or generate the stored "
            "name, and check the resolved path stays under the directory."
        ),
    ),
    Rule(
        id="asvsdupload.download-filename-encoded",
        title="A Content-Disposition header built from a variable quotes or sanitises the name",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_download_header,
        blind_spots=(
            "Finds a Content-Disposition header whose value contains a variable and looks for a "
            "quote, secure_filename, basename, encodeURIComponent or content-disposition package "
            "step in the function. It does not check the step is applied to the filename, that the "
            "encoding follows RFC 6266, or that CR and LF are removed, and a framework helper that "
            "builds the header (send_file with download_name, res.download) is not examined. "
            + _BLIND
        ),
        remedy=(
            "Encode the filename (urllib.parse.quote with filename*=UTF-8'') or use the "
            "framework's download helper."
        ),
    ),
)
