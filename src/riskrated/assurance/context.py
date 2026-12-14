"""Everything the assurance gates read, loaded once and strictly."""

from __future__ import annotations

from dataclasses import dataclass

from ..config import Config
from ..decisions.lockfile import Lock, LockError
from ..decisions.lockfile import loads as load_lock
from ..errors import ConfigError
from ..register import Register
from .ratchet import RatchetFile, load_ratchet
from .ratings import Rating, read_ratings
from .requirements import Requirement, load_requirements, scan_requirement_tags
from .scoring import row_tiers


@dataclass(frozen=True)
class Inputs:
    config: Config
    register: Register
    ratings: dict[str, Rating]
    tiers: dict[str, str]
    requirements: tuple[Requirement, ...] | None
    tags: dict[str, list[str]]
    lock: Lock | None
    ratchet: RatchetFile | None


def read_lock(config: Config, *, required: bool) -> Lock | None:
    path = config.resolve(config.assurance.lock_path)
    if not path.is_file():
        if required or config.assurance.lock_configured:
            raise ConfigError(f"decisions lockfile not found: {path} (run `rr scan --update`)")
        return None
    try:
        return load_lock(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, LockError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def build_inputs(config: Config, register: Register) -> Inputs:
    ratings = read_ratings(register)
    settings = config.assurance
    requirements: tuple[Requirement, ...] | None = None
    tags: dict[str, list[str]] = {}
    if settings.requirements_path is not None:
        requirements = load_requirements(config.resolve(settings.requirements_path))
        for layer in config.layers:
            if layer.kind == "pytest":
                for ref, ids in scan_requirement_tags(config, layer).items():
                    tags.setdefault(ref, []).extend(ids)
    return Inputs(
        config=config,
        register=register,
        ratings=ratings,
        tiers=row_tiers(settings.scoring, ratings),
        requirements=requirements,
        tags=tags,
        lock=read_lock(config, required=False),
        ratchet=load_ratchet(config.resolve(settings.ratchet_path)),
    )
