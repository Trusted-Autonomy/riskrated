"""Start the Decider model server that comes with the `decider-ai` package (`serve_script =
"decider"`), without a script from the project or a clone of anything.

typed-ask starts a server by running `script MODEL PORT`. rr writes that three-line script into a
private temporary directory (mode 0700, removed when the backend closes) and points it at this
interpreter, so the server runs from the same environment as rr and nothing outside it is
looked up. The server binds to 127.0.0.1 only.
"""

from __future__ import annotations

import importlib.util
import os
import shlex
import stat
import sys
import tempfile
from pathlib import Path

from ..errors import RiskratedError

INSTALL_HINT = 'install it with: pip install "riskrated[decider]"'
# the server needs the weights and configs, not the repo's README
_SKIP = [".gitattributes", "*.md"]
_NEEDED = ("decider", "uvicorn", "fastapi", "huggingface_hub")


class ServeSetupError(RiskratedError):
    """The built-in Decider server cannot be started on this machine."""


def check_packages() -> None:
    if sys.platform == "win32":
        raise ServeSetupError(
            'serve_script = "decider" is not supported on Windows (the Decider server is '
            "untested there); run the server yourself and use [review].url"
        )
    missing = [m for m in _NEEDED if importlib.util.find_spec(m) is None]
    if missing:
        raise ServeSetupError(
            f"the built-in Decider server needs these packages, which are not installed: "
            f"{', '.join(missing)}; {INSTALL_HINT}"
        )


def write_launcher() -> Path:
    """The launcher script, in a fresh private directory the caller removes with `.parent`."""
    directory = Path(tempfile.mkdtemp(prefix="rr-decider-"))
    script = directory / "serve.sh"
    script.write_text(
        "#!/bin/sh\n"
        "# written by riskrated: serve the model $1 on 127.0.0.1:$2 with the decider-ai server\n"
        f'DECIDER_MODEL="$1" exec {shlex.quote(sys.executable)} -m uvicorn decider.serve:app '
        '--host 127.0.0.1 --port "$2"\n',
        encoding="utf-8",
    )
    os.chmod(script, stat.S_IRWXU)
    return script


def model_is_cached(model: str) -> bool:
    """True when `model` is a local directory, or a Hugging Face repo already in the local cache
    (so starting the server will not download it)."""
    if os.path.isabs(model):
        return Path(model).is_dir()
    from huggingface_hub import snapshot_download
    from huggingface_hub.errors import LocalEntryNotFoundError

    try:
        snapshot_download(repo_id=model, local_files_only=True, ignore_patterns=_SKIP)
    except LocalEntryNotFoundError:
        return False
    return True


def fetch_model(model: str) -> str:
    """Download `model` into the Hugging Face cache (resumes a partial download). Returns the
    local directory. A local directory is returned as is."""
    if os.path.isabs(model):
        if not Path(model).is_dir():
            raise ServeSetupError(f"{model} is not a directory")
        return model
    from huggingface_hub import snapshot_download
    from huggingface_hub.errors import HfHubHTTPError

    try:
        return str(snapshot_download(repo_id=model, ignore_patterns=_SKIP))
    except (HfHubHTTPError, OSError) as exc:
        raise ServeSetupError(
            f"could not download {model} from Hugging Face ({type(exc).__name__}: {exc}); check "
            "the network and the model id, or set [review].model_label to a local directory"
        ) from exc
