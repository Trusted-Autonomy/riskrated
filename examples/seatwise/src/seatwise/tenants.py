"""Cross-tenant object authorization: an account may only read its own objects."""

from __future__ import annotations

from .errors import NotFound
from .models import Caller, Notebook


def require_same_account(caller: Caller, notebook: Notebook | None) -> Notebook:
    """Return the notebook if the caller may read it, else raise NotFound.

    Another account's notebook answers 404, the same as a missing one, so a caller cannot
    probe which ids exist. Support staff may read a notebook its owner shared with support.
    """
    if notebook is None:
        raise NotFound("no such notebook")
    if caller.account_id == notebook.account_id or (
        caller.role == "support" and notebook.shared_with_support
    ):
        return notebook
    raise NotFound("no such notebook")
