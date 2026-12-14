import pytest

from seatwise.errors import NotFound
from seatwise.models import Caller
from seatwise.tenants import require_same_account


# vv: dec:seatwise/tenants.py::require_same_account::1#v1
def test_owner_can_read_own_notebook(store):
    notebook = store.notebooks["nb-a"]
    assert require_same_account(Caller("acct-a"), notebook) is notebook


# vv: dec:seatwise/tenants.py::require_same_account::1#v4
def test_other_account_gets_not_found(store):
    with pytest.raises(NotFound):
        require_same_account(Caller("acct-b"), store.notebooks["nb-a"])


def test_missing_notebook_is_not_found():
    with pytest.raises(NotFound):
        require_same_account(Caller("acct-a"), None)


# vv: dec:seatwise/tenants.py::require_same_account::1#v2
def test_support_can_read_a_notebook_shared_with_support(store):
    notebook = store.notebooks["nb-shared"]
    assert require_same_account(Caller("staff", role="support"), notebook) is notebook


# vv: dec:seatwise/tenants.py::require_same_account::1#v3
def test_support_cannot_read_an_unshared_notebook(store):
    with pytest.raises(NotFound):
        require_same_account(Caller("staff", role="support"), store.notebooks["nb-a"])
