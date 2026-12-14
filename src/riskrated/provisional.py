"""The notice `rr` prints whenever a register holds provisional (model drafted) rows, and the
`rr --provisional` trial mode.

Provisional rows never reach `Register.rows`, so no gate counts them. The notice only makes
sure a person sees that they exist. It never changes an exit code.

Trial mode (`rr --provisional [--provisional-score N] <command>`) is the one way to let the gates
see them before a person promotes them. `activate_trial` is called once by `rr` for the
whole command. `load_register_noticed` then converts the provisional rows (`trial_register`: they
join `rows` with the trial score; the file is not touched) and prints the PROVISIONAL RUN banner
instead of the notice. Everything that reads the converted register is marked: the banner, the
report header, the run record. The mode lives in this module for the length of one command and
`clear_trial` ends it, so it can never carry into a later command in the same process."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from .register import Register, TrialInfo, load_register, trial_register

MAX_LISTED = 10
SCORE_FLAG = "--provisional-score"
MIN_SCORE_SOURCE = "[gate].min_score"


@dataclass
class _Trial:
    score: int
    source: str
    converted: TrialInfo | None = None  # set when a register with provisional rows was loaded


_trial: _Trial | None = None


def activate_trial(score: int, source: str) -> None:
    """Start trial mode for the command about to run. `source` says where the score came from."""
    global _trial
    _trial = _Trial(score, source)


def clear_trial() -> None:
    global _trial
    _trial = None


def trial_active() -> bool:
    return _trial is not None


def trial_banner(info: TrialInfo | None) -> str | None:
    """The line that marks every output of a trial run as not a verdict; None outside a trial."""
    if info is None:
        return None
    n = len(info.ids)
    return (
        f"PROVISIONAL RUN: {n} model-drafted {'row' if n == 1 else 'rows'} counted as "
        f"{'a row' if n == 1 else 'rows'} with score {info.score} (from {info.score_source}). "
        f"Not a verdict."
    )


def active_banner() -> str | None:
    """The banner for the trial that converted a register in this command, else None."""
    return trial_banner(_trial.converted) if _trial is not None else None


def provisional_notice(register: Register) -> str | None:
    """One line, or None when the register has no provisional rows."""
    rows = register.provisional
    if not rows:
        return None
    ids = [r.id for r in rows]
    listed = ", ".join(ids[:MAX_LISTED])
    if len(ids) > MAX_LISTED:
        listed += f" and {len(ids) - MAX_LISTED} more"
    return (
        f"rr: {len(ids)} provisional risk row(s) in {register.path} "
        f"(model drafted, excluded from every gate until a person promotes them): {listed}"
    )


def emit_provisional_notice(register: Register) -> None:
    """Print the notice to stderr (stdout may be a report or a table someone pipes)."""
    notice = provisional_notice(register)
    if notice is not None:
        print(notice, file=sys.stderr)


def load_register_noticed(path: Path, fmt: str) -> Register:
    """`load_register`, then the notice (or, in trial mode, the conversion and the banner). For
    commands that read the register but are not gates on provisional rows themselves."""
    register = load_register(path, fmt)
    if _trial is not None:
        register = trial_register(register, _trial.score, _trial.source)
        if register.trial is None:
            print(
                f"rr: --provisional was given but {register.path} has no provisional rows; "
                f"this is an ordinary run and its result is a real verdict",
                file=sys.stderr,
            )
        else:
            _trial.converted = register.trial
            ids = ", ".join(register.trial.ids[:MAX_LISTED])
            if len(register.trial.ids) > MAX_LISTED:
                ids += f" and {len(register.trial.ids) - MAX_LISTED} more"
            print(f"rr: {trial_banner(register.trial)} Rows: {ids}", file=sys.stderr)
        return register
    emit_provisional_notice(register)
    return register


def vacuous_pass_note(register: Register) -> str | None:
    """Said next to a PASS verdict that reviewed no rows while provisional rows exist."""
    if register.rows or not register.provisional:
        return None
    return (
        f"note: no reviewed rows, so this verdict checked nothing; "
        f"{len(register.provisional)} provisional row(s) were not checked"
    )
