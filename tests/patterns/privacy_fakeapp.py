"""Tiny in-memory fake apps for the privacy packs, with switchable flaws (synthetic data only)."""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import datetime, timedelta
from typing import Any

LOG = logging.getLogger("privacyfake")


class FakeRightsApp:
    """Three stores (crm, mailing, analytics) plus a processing flag per subject and right."""

    def __init__(self, **flaws: Any) -> None:
        self.flaws = flaws
        self.crm: dict[str, dict[str, str]] = {}
        self.mailing: dict[str, dict[str, str]] = {}
        self.analytics: list[dict[str, str]] = []
        self._analytics_owner: list[str] = []
        self.backup: dict[str, dict[str, str]] = {}
        self.erased: set[str] = set()
        self.processing: dict[tuple[str, str], bool] = {}
        self._n = 0

    def create(self, values: dict[str, str]) -> str:
        self._n += 1
        sid = f"subject-{self._n}"
        self.crm[sid] = dict(values)
        self.mailing[sid] = {k: values[k] for k in ("full_name", "email")}
        self.analytics.append({"email": values["email"]})
        self._analytics_owner.append(sid)
        self.backup[sid] = dict(values)
        for right in ("restriction", "objection", "opt-out"):
            self.processing[(sid, right)] = True
        return sid

    # --- probes ---
    def read_crm(self, sid: str) -> dict[str, str] | None:
        return self.crm.get(sid)

    def read_mailing(self, sid: str) -> dict[str, str] | None:
        return self.mailing.get(sid)

    def read_analytics(self, sid: str) -> list[dict[str, str]]:
        return [
            row
            for row, owner in zip(self.analytics, self._analytics_owner, strict=True)
            if owner == sid
        ]

    # --- entry points ---
    def erase(self, sid: str) -> None:
        skip = self.flaws.get("skip_system")
        if sid in self.erased and self.flaws.get("not_idempotent"):
            raise KeyError(sid)
        if sid in self.erased and self.flaws.get("resurrect"):
            self.crm[sid] = dict(self.backup[sid])
            return
        targets = list(self.crm) if self.flaws.get("erase_everyone") else [sid]
        for target in targets:
            self.crm.pop(target, None)
            if skip != "mailing":
                self.mailing.pop(target, None)
            if skip != "analytics":
                for i, owner in enumerate(self._analytics_owner):
                    if owner == target:
                        self.analytics[i] = {"email": ""}
        self.erased.add(sid)

    def export(self, sid: str, fmt: str) -> str:
        rows = dict(self.crm.get(sid, {}))
        if self.flaws.get("export_incomplete"):
            rows.pop("phone", None)
        if self.flaws.get("export_leaks_other"):
            other = next(s for s in self.crm if s != sid)
            rows["note"] = f"also on file: {self.crm[other]['email']}"
        if self.flaws.get("export_not_parseable"):
            return "name: " + ", ".join(rows.values())
        if fmt == "json":
            return json.dumps({"subject": sid, "data": rows}, sort_keys=True)
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["field", "value"])
        for key in sorted(rows):
            writer.writerow([key, rows[key]])
        return out.getvalue()

    def correct(self, sid: str, field: str, value: str) -> None:
        self.crm[sid][field] = value
        if field in self.mailing[sid] and self.flaws.get("stale_copy") != "mailing":
            self.mailing[sid][field] = value
        if field == "email":
            for i, owner in enumerate(self._analytics_owner):
                if owner == sid:
                    self.analytics[i] = {"email": value}
        if self.flaws.get("correct_everyone"):
            for other in self.crm:
                if other != sid:
                    self.crm[other][field] = value

    def act(self, sid: str, right: str) -> None:
        if self.flaws.get("act_noop"):
            return
        targets = [s for s in self.crm] if self.flaws.get("act_everyone") else [sid]
        for target in targets:
            self.processing[(target, right)] = False

    def is_processed(self, sid: str, right: str) -> bool:
        return self.processing[(sid, right)]


class FakeControlsApp:
    """Consent guard, retention job with a controllable clock, and operations that may log."""

    def __init__(self, **flaws: Any) -> None:
        self.flaws = flaws
        self.grants: dict[tuple[str, str], bool] = {}
        self.subjects: dict[str, dict[str, str]] = {}
        self.records: dict[str, tuple[str, datetime]] = {}
        self.now = datetime(2031, 6, 15, 12, 0)
        self._n = 0

    def create(self, values: dict[str, str]) -> str:
        self._n += 1
        sid = f"subject-{self._n}"
        self.subjects[sid] = dict(values)
        return sid

    # consent and purposes
    def grant(self, sid: str, purpose: str) -> None:
        self.grants[(sid, purpose)] = True

    def withdraw(self, sid: str, purpose: str) -> None:
        if self.flaws.get("ignore_withdrawal"):
            return
        for key in list(self.grants):
            who, what = key
            if self.flaws.get("withdraw_all_subjects") and what == purpose:
                self.grants[key] = False
            elif self.flaws.get("withdraw_all_purposes") and who == sid:
                self.grants[key] = False
            elif key == (sid, purpose):
                self.grants[key] = False

    def guard(self, sid: str, purpose: str) -> bool:
        if self.flaws.get("guard_allows_any_purpose"):
            return any(v for (who, _p), v in self.grants.items() if who == sid)
        return self.grants.get((sid, purpose), False)

    # retention
    def set_now(self, moment: datetime) -> None:
        self.now = moment.replace(tzinfo=None)

    def create_record(self, sid: str) -> str:
        rid = f"record-{len(self.records) + 1}"
        self.records[rid] = (sid, self.now)
        return rid

    def run_retention(self, days: int) -> None:
        if self.flaws.get("keep_past_retention"):
            return
        effective = days - 5 if self.flaws.get("remove_early") else days
        cutoff = self.now - timedelta(days=effective)
        for rid in [r for r, (_s, created) in self.records.items() if created < cutoff]:
            del self.records[rid]

    # operations
    def sign_up(self, sid: str) -> None:
        values = self.subjects[sid]
        if self.flaws.get("log_email"):
            LOG.info("sign up for %s", values["email"])
        elif self.flaws.get("log_email_local_part"):
            LOG.warning("new account %s", values["email"].split("@")[0])
        elif self.flaws.get("print_name"):
            print("created", values["full_name"])
        else:
            LOG.info("sign up for %s", sid)

    def export(self, sid: str) -> None:
        digits = "".join(c for c in self.subjects[sid]["phone"] if c.isdigit())
        if self.flaws.get("log_phone_digits"):
            LOG.debug("export contact %s", digits)
        else:
            LOG.debug("export for %s", sid)
