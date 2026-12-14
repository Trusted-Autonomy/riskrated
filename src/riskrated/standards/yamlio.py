"""Strict YAML reading and deterministic YAML writing for packs and plans.

Strict means: UTF-8 only, a size cap, YAML 1.1 safe types only, and duplicate mapping keys are an
error (PyYAML would silently keep the last one, which in an edited plan could hide a decision).
Dates are not special: write them as quoted strings, a bare date is rejected by the schema checks
because it is not a string.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from riskrated.errors import RiskratedError

MAX_BYTES = 16 * 1024 * 1024
MAX_NODES = 2_000_000
MAX_DEPTH = 100


class YamlError(RiskratedError):
    """A YAML file cannot be read as strict, safe YAML."""

    def __init__(self, path: Path, line: int | None, message: str) -> None:
        where = f"{path}:{line}" if line is not None else f"{path}"
        super().__init__(f"{where}: {message}")


def _reject_duplicate_keys(path: Path, root: yaml.Node) -> None:
    seen_nodes: set[int] = set()
    stack: list[yaml.Node] = [root]
    while stack:
        node = stack.pop()
        if id(node) in seen_nodes:
            continue
        seen_nodes.add(id(node))
        if isinstance(node, yaml.MappingNode):
            keys: set[tuple[str, str]] = set()
            for key_node, value_node in node.value:
                if not (
                    isinstance(key_node, yaml.ScalarNode)
                    and key_node.tag == "tag:yaml.org,2002:str"
                ):
                    raise YamlError(
                        path,
                        key_node.start_mark.line + 1,
                        "mapping keys must be plain strings (quote a key such as 1, yes or null)",
                    )
                if isinstance(key_node, yaml.ScalarNode):
                    marker = (key_node.tag, key_node.value)
                    if marker in keys:
                        raise YamlError(
                            path,
                            key_node.start_mark.line + 1,
                            f"duplicate key {key_node.value!r} (YAML would silently keep the last)",
                        )
                    keys.add(marker)
                stack.append(value_node)
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)


def _children(node: yaml.Node) -> list[yaml.Node]:
    if isinstance(node, yaml.MappingNode):
        return [n for pair in node.value for n in pair]
    if isinstance(node, yaml.SequenceNode):
        return list(node.value)
    return []


def _check_expansion(path: Path, root: yaml.Node) -> None:
    """Refuse a document whose alias-expanded size or nesting is beyond MAX_NODES/MAX_DEPTH.

    Counted once per node (memoised), so an alias bomb is measured, not expanded.
    """
    size: dict[int, int] = {}
    depth: dict[int, int] = {}
    visiting: set[int] = set()
    stack: list[tuple[yaml.Node, bool]] = [(root, False)]
    while stack:
        node, done = stack.pop()
        key = id(node)
        if key in size:
            continue
        if not done:
            if key in visiting:
                raise YamlError(path, None, "a recursive alias (a value that contains itself)")
            visiting.add(key)
            stack.append((node, True))
            stack.extend((k, False) for k in _children(node) if id(k) not in size)
            continue
        kids = _children(node)
        size[key] = 1 + sum(size.get(id(k), 1) for k in kids)
        depth[key] = 1 + max((depth.get(id(k), 1) for k in kids), default=0)
        if size[key] > MAX_NODES:
            raise YamlError(
                path, None,
                f"expands to more than {MAX_NODES} values once aliases are resolved (alias bomb)",
            )  # fmt: skip
        if depth[key] > MAX_DEPTH:
            raise YamlError(path, None, f"nested deeper than {MAX_DEPTH} levels")


def parse_strict_yaml(path: Path, raw: bytes) -> Any:
    if len(raw) > MAX_BYTES:
        raise YamlError(path, None, f"larger than {MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise YamlError(path, None, f"not valid UTF-8: {exc}") from exc
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            raise YamlError(path, None, "file is empty")
        _reject_duplicate_keys(path, node)
        _check_expansion(path, node)
        return loader.construct_document(node)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        problem = getattr(exc, "problem", None) or str(exc)
        raise YamlError(path, line, f"invalid YAML: {problem}") from exc
    except RecursionError as exc:
        raise YamlError(path, None, "nested too deeply to read safely") from exc
    except TypeError as exc:
        raise YamlError(
            path, None, f"unsupported YAML structure (a key that is not a scalar?): {exc}"
        ) from exc
    finally:
        loader.dispose()


def load_strict_yaml(path: Path) -> Any:
    if not path.is_file():
        raise YamlError(path, None, "file not found")
    return parse_strict_yaml(path, path.read_bytes())


def dump_yaml(data: Any) -> str:
    """Deterministic block-style YAML: insertion order, no aliases, UTF-8 characters kept."""
    return yaml.dump(
        data,
        Dumper=_NoAliasDumper,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
        width=100,
    )


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def canonical_json(value: Any) -> str:
    """The one JSON form every hash in the standards layer is taken over."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
