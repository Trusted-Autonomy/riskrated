#!/usr/bin/env python3
# ruff: noqa: E501
"""Build or check the `owasp-asvs` pack (a development tool; not part of the wheel).

    build_asvs_pack.py check --source ASVS.json [--chapters V1,V2]   # validate fragments
    build_asvs_pack.py build --source ASVS.json                      # write the pack files
    build_asvs_pack.py passages --source ASVS.json --out P.json      # for `rr check standard --passages`

`--source` is the OWASP ASVS 5.0.0 JSON (tag v5.0.0_release, 5.0/docs_en/..._en.json). It is read
here and never copied into the pack: the pack keeps a letters-only fingerprint of each requirement
and our paraphrase. The paraphrases live in `asvs-source/fragments/Vn.yaml`, one file per chapter.

Licence: CC BY-SA 4.0 (see ../LICENSE), like the pack this builds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
PACKAGE = HERE.parent
FRAGMENTS = PACKAGE / "asvs-source" / "fragments"
PACK_DIR = PACKAGE / "src" / "riskrated_owasp" / "packs" / "owasp-asvs"

PACK_ID = "owasp-asvs"
SOURCE_TAG = "v5.0.0_release"
SOURCE_COMMIT = "5cf9b032440be53ce345ab3c130fda46ba1ce7a2"
SOURCE_URL = "https://github.com/OWASP/ASVS/tree/v5.0.0_release/5.0"
RETRIEVED_ON = "2026-12-17"

MAX_PARAPHRASE = 400  # the loader caps at 420
SHINGLE = 6  # no run of this many consecutive words may appear in both source and paraphrase
FRAGMENT_KEYS = {
    "id", "title", "paraphrase", "question", "look_for", "gap_signs", "reviewer_role", "context",
}

# context hint -> riskrated collector mapping. Facts shown to a reviewer, never a verdict.
HINTS: dict[str, dict[str, Any]] = {
    "cross_tenant_pattern": {
        "collector": "pattern_applied",
        "rationale": "The cross-tenant-object-auth pattern pack writes tests for object-level access checks; a generated and wired test file is a fact about the project's tests, not proof of this requirement.",
        "params": {"pack": "cross-tenant-object-auth", "label": "cross-tenant object tests generated for this project"},
    },
    "guards_tested": {
        "collector": "guards_tested",
        "rationale": "Checks in code are often boolean decisions. How many guard-shaped decisions are reached by a test is context for the reviewer; it does not say which decisions matter for this requirement.",
    },
    "auth_tests": {
        "collector": "files_present",
        "rationale": "Tests whose file names mention authentication, login, passwords or tokens are a fact for the reviewer; the names say nothing about which attacks they try.",
        "params": {"label": "authentication, password or token tests", "any_of": ["*test_*auth*", "*test_*login*", "*test_*password*", "*test_*token*", "*test_*mfa*", "*test_*otp*"]},
    },
    "session_tests": {
        "collector": "files_present",
        "rationale": "Tests whose file names mention sessions, cookies or logout are a fact for the reviewer, not proof of any session property.",
        "params": {"label": "session or cookie tests", "any_of": ["*test_*session*", "*test_*cookie*", "*test_*logout*"]},
    },
    "access_control_tests": {
        "collector": "files_present",
        "rationale": "Tests whose file names mention permissions, roles or access control are a fact for the reviewer; the names say nothing about which routes or objects they cover.",
        "params": {"label": "authorization or access-control tests", "any_of": ["*test_*authz*", "*test_*permission*", "*test_*access_control*", "*test_*rbac*", "*test_*role*", "*test_*forbidden*", "*test_*idor*", "*test_*tenant*"]},
    },
    "validation_tests": {
        "collector": "files_present",
        "rationale": "Tests whose file names mention input validation, injection, escaping or sanitization are a fact for the reviewer, not proof that every input is covered.",
        "params": {"label": "input validation, injection or encoding tests", "any_of": ["*test_*validat*", "*test_*inject*", "*test_*sanitiz*", "*test_*escap*", "*test_*xss*", "*test_*encod*", "*test_*sqli*"]},
    },
    "crypto_tests": {
        "collector": "files_present",
        "rationale": "Tests whose file names mention cryptography, hashing, keys or TLS are a fact for the reviewer; the names say nothing about algorithm or key choices.",
        "params": {"label": "cryptography, key or TLS tests", "any_of": ["*test_*crypto*", "*test_*encrypt*", "*test_*hash*", "*test_*tls*", "*test_*cert*", "*test_*signature*", "*test_*random*"]},
    },
    "logging_tests": {
        "collector": "files_present",
        "rationale": "Tests whose file names mention logging, audit or error handling are a fact for the reviewer, not proof of what is or is not logged.",
        "params": {"label": "logging, audit or error-handling tests", "any_of": ["*test_*log*", "*test_*audit*", "*test_*error_handl*", "*test_*exception*"]},
    },
    "upload_tests": {
        "collector": "files_present",
        "rationale": "Tests whose file names mention uploads or file handling are a fact for the reviewer, not proof that every file path or type is covered.",
        "params": {"label": "file upload or file handling tests", "any_of": ["*test_*upload*", "*test_*file_type*", "*test_*path_traversal*", "*test_*filename*", "*test_*zip*"]},
    },
    "dependency_manifests": {
        "collector": "files_present",
        "rationale": "A dependency manifest or lock file is a fact: it shows what is declared, and says nothing about whether the versions are safe or maintained.",
        "params": {"label": "dependency manifests or lock files", "any_of": ["requirements*.txt", "pyproject.toml", "poetry.lock", "uv.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "go.sum", "pom.xml", "gradle.lockfile", "Gemfile.lock", "composer.lock"]},
    },
    "sbom": {
        "collector": "files_present",
        "rationale": "A software bill of materials file is a fact; its presence says nothing about whether it is complete or current.",
        "params": {"label": "software bill of materials", "any_of": ["*sbom*", "*.cdx.json", "*.spdx.json", "bom.xml"]},
    },
    "security_policy": {
        "collector": "files_present",
        "rationale": "A written security policy or threat model is a fact; whether it is followed or current is for the reviewer.",
        "params": {"label": "security policy or threat model documents", "any_of": ["SECURITY.md", "*threat*model*", "*security*policy*", "docs/security*"]},
    },
}

NATURE_KEYS = ("nature", "nature_note", "candidate_monitor")
KEPT_DISPOSITIONS = ("compiled", "out_of_scope")
VERSION = "0.3.0"


def _walk(node: Any) -> Any:
    yield node
    if isinstance(node, dict):
        for value in node.values():
            yield from _walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value)


def _share_hint_params(node: Any, shared: set[int]) -> Any:
    """Make a kept clause alias the very objects a regenerated clause aliases. YAML anchors (`&id001`)
    are written for objects that occur twice, so a kept clause's params that were an alias in the file
    (it defines the anchor a later clause uses, or points at one defined earlier) must be the same object
    as the matching hint's params; otherwise the rebuilt file would write the anchors differently."""
    if isinstance(node, dict):
        if id(node) in shared:
            for spec in HINTS.values():
                if "params" in spec and spec["params"] == node:
                    return spec["params"]
        return {k: _share_hint_params(v, shared) for k, v in node.items()}
    if isinstance(node, list):
        return [_share_hint_params(v, shared) for v in node]
    return node


def existing_pack() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """What a rebuild must not regenerate, read from the pack on disk: `(natures, kept)`, both by clause id.

    `natures`: the `nature` fields of the judgment clauses; classifications of what a clause asks for,
    kept in the pack file (not in the fragments).
    `kept`: every `compiled` (and `out_of_scope`) clause, whole and verbatim. Those are decisions made
    after the fragments were written (a monitor, its mappings, the automated scope, the human part), and
    the fragments know nothing about them."""
    path = PACK_DIR / "constitution.yaml"
    if not path.exists():
        return {}, {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    clauses = data.get("clauses", [])
    seen: dict[int, int] = {}
    for node in _walk(clauses):
        if isinstance(node, (dict, list)):
            seen[id(node)] = seen.get(id(node), 0) + 1
    shared = {i for i, n in seen.items() if n > 1}
    natures = {
        c["id"]: {k: c[k] for k in NATURE_KEYS if k in c}
        for c in clauses
        if c.get("disposition") not in KEPT_DISPOSITIONS
    }
    kept = {
        c["id"]: _share_hint_params(c, shared)
        for c in clauses
        if c.get("disposition") in KEPT_DISPOSITIONS
    }
    return natures, kept


def warn_missing_natures(clauses: list[dict[str, Any]]) -> None:
    missing = [c["id"] for c in clauses if c["disposition"] not in KEPT_DISPOSITIONS and "nature" not in c]
    if missing:
        print(
            f"warning: {len(missing)} judgment clause(s) have no nature yet "
            f"({', '.join(missing[:6])}{', ...' if len(missing) > 6 else ''}); "
            "`rr check standard` fails until each gets one",
            file=sys.stderr,
        )


def fingerprint(text: str) -> str:
    folded = unicodedata.normalize("NFKC", text).lower()
    return hashlib.sha256(re.sub(r"[^a-z]", "", folded).encode("ascii")).hexdigest()


def words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", unicodedata.normalize("NFKC", text).lower())


def shingles(text: str) -> set[tuple[str, ...]]:
    w = words(text)
    return {tuple(w[i : i + SHINGLE]) for i in range(len(w) - SHINGLE + 1)}


def load_source(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if raw.get("Version") != "5.0.0":
        sys.exit(f"{path}: expected ASVS 5.0.0, got {raw.get('Version')!r}")
    reqs: list[dict[str, Any]] = []
    for chapter in raw["Requirements"]:
        for section in chapter["Items"]:
            for item in section["Items"]:
                reqs.append(
                    {
                        "id": item["Shortcode"],
                        "chapter": chapter["Shortcode"],
                        "chapter_name": chapter["Name"],
                        "section": section["Name"],
                        "level": int(item["L"]),
                        "text": item["Description"],
                    }
                )
    return raw, reqs


def load_fragments(chapters: set[str] | None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    problems: list[str] = []
    found: dict[str, dict[str, Any]] = {}
    for path in sorted(FRAGMENTS.glob("V*.yaml")):
        chapter = path.stem
        if chapters is not None and chapter not in chapters:
            continue
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            problems.append(f"{path.name}: must be a list of clauses")
            continue
        for item in data:
            if not isinstance(item, dict) or "id" not in item:
                problems.append(f"{path.name}: an entry has no id")
                continue
            cid = str(item["id"])
            if cid in found:
                problems.append(f"{path.name}: duplicate fragment for {cid}")
            if not cid.startswith(chapter + "."):
                problems.append(f"{path.name}: {cid} is not in chapter {chapter}")
            found[cid] = item
    return found, problems


def _text(problems: list[str], cid: str, item: dict[str, Any], key: str) -> str:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        problems.append(f"{cid}: {key} is missing or empty")
        return ""
    return value.strip()


def _text_list(problems: list[str], cid: str, item: dict[str, Any], key: str, minimum: int) -> list[str]:
    value = item.get(key)
    if not isinstance(value, list) or len(value) < minimum:
        problems.append(f"{cid}: {key} needs a list of at least {minimum}")
        return []
    out = []
    for entry in value:
        if not isinstance(entry, str) or not entry.strip():
            problems.append(f"{cid}: {key} has an empty or non-text entry")
        else:
            out.append(entry.strip())
    return out


def check(reqs: list[dict[str, Any]], chapters: set[str] | None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    fragments, problems = load_fragments(chapters)
    by_id = {r["id"]: r for r in reqs}
    wanted = {r["id"] for r in reqs if chapters is None or r["chapter"] in chapters}
    for missing in sorted(wanted - set(fragments), key=_sort_key):
        problems.append(f"{missing}: no fragment")
    for extra in sorted(set(fragments) - wanted, key=_sort_key):
        problems.append(f"{extra}: fragment for a requirement that does not exist")
    seen_titles: dict[tuple[str, str], str] = {}
    for cid, item in fragments.items():
        if cid not in by_id:
            continue
        for key in sorted(set(item) - FRAGMENT_KEYS):
            problems.append(f"{cid}: unknown key {key!r}")
        title = _text(problems, cid, item, "title")
        if len(words(title)) > 9:
            problems.append(f"{cid}: title is {len(words(title))} words (cap 9)")
        key = (by_id[cid]["chapter"], title.lower())
        if key in seen_titles:
            problems.append(f"{cid}: title repeats {seen_titles[key]}'s: {title!r}")
        seen_titles[key] = cid
        paraphrase = _text(problems, cid, item, "paraphrase")
        if len(paraphrase) > MAX_PARAPHRASE:
            problems.append(f"{cid}: paraphrase is {len(paraphrase)} characters (cap {MAX_PARAPHRASE})")
        source = by_id[cid]["text"]
        question = _text(problems, cid, item, "question")
        look_for = _text_list(problems, cid, item, "look_for", 2)
        gap_signs = _text_list(problems, cid, item, "gap_signs", 1)
        for label, body in [("paraphrase", paraphrase), ("question", question), *[("look_for", t) for t in look_for], *[("gap_signs", t) for t in gap_signs]]:
            if shingles(source) & shingles(body):
                problems.append(f"{cid}: {label} copies a run of {SHINGLE}+ words from the requirement; reword it")
        role = _text(problems, cid, item, "reviewer_role")
        if len(role) > 90:
            problems.append(f"{cid}: reviewer_role is long; name a role, not a sentence")
        hints = item.get("context", [])
        if hints is None:
            hints = []
        if not isinstance(hints, list) or any(h not in HINTS for h in hints) or len(set(hints)) != len(hints):
            problems.append(f"{cid}: context must be a list of distinct hints from: {', '.join(sorted(HINTS))}")
    return fragments, problems


def _sort_key(cid: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", cid))


def build(raw: dict[str, Any], reqs: list[dict[str, Any]], source_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    fragments, problems = check(reqs, None)
    if problems:
        sys.exit("fragments are not ready:\n  " + "\n  ".join(problems[:40]) + (f"\n  ... {len(problems) - 40} more" if len(problems) > 40 else ""))
    clauses: list[dict[str, Any]] = []
    natures, kept = existing_pack()
    ids = {r["id"] for r in reqs}
    if gone := sorted(set(kept) - ids):
        sys.exit(f"the pack holds compiled or out_of_scope clauses for ids not in the source: {', '.join(gone)}")
    for req in sorted(reqs, key=lambda r: _sort_key(r["id"])):
        if req["id"] in kept:
            if kept[req["id"]].get("source_sha256") != fingerprint(req["text"]):
                sys.exit(f"{req['id']}: the kept {kept[req['id']]['disposition']} clause has a different source_sha256 than the source text; fix it by hand")
            clauses.append(kept[req["id"]])
            continue
        frag = fragments[req["id"]]
        context = []
        for n, hint in enumerate(frag.get("context") or [], 1):
            spec = HINTS[hint]
            entry: dict[str, Any] = {
                "id": f"{req['id']}.c{n}",
                "collector": spec["collector"],
                "verification": "unverified",
                "rationale": spec["rationale"],
            }
            if "params" in spec:
                entry["params"] = spec["params"]
            context.append(entry)
        clause: dict[str, Any] = {
            "id": req["id"],
            "practice": req["chapter"],
            "title": f"{frag['title'].strip()} (L{req['level']})",
            "paraphrase": frag["paraphrase"].strip(),
            "source_sha256": fingerprint(req["text"]),
            "id_status": "verified",
            "disposition": "judgment",
            **natures.get(req["id"], {}),
            "rubric": {
                "question": frag["question"].strip(),
                "look_for": [t.strip() for t in frag["look_for"]],
                "gap_signs": [t.strip() for t in frag["gap_signs"]],
                "reviewer_role": frag["reviewer_role"].strip(),
            },
        }
        if context:
            clause["context"] = context
        clauses.append(clause)
    warn_missing_natures(clauses)
    constitution = {
        "schema": "rr-standard-constitution",
        "schema_version": 1,
        "pack": PACK_ID,
        "clauses": clauses,
    }
    chapters = []
    seen: set[str] = set()
    for req in sorted(reqs, key=lambda r: _sort_key(r["id"])):
        if req["chapter"] not in seen:
            seen.add(req["chapter"])
            chapters.append({"id": req["chapter"], "group": "ASVS", "title": req["chapter_name"]})
    levels = {n: sum(1 for r in reqs if r["level"] == n) for n in (1, 2, 3)}
    pack = {
        "schema": "rr-standard-pack",
        "schema_version": 1,
        "schema_status": "provisional",
        "id": PACK_ID,
        "version": VERSION,
        "title": "OWASP Application Security Verification Standard 5.0.0",
        "short_title": "OWASP ASVS 5.0.0",
        "status": "unreviewed-draft",
        "owner": "riskrated maintainers",
        "authority": "OWASP Foundation (OWASP Application Security Verification Standard project)",
        "edition": "OWASP ASVS 5.0.0 (released 2025-05-30)",
        "clause_id_pattern": r"^V[0-9]+\.[0-9]+\.[0-9]+$",
        "source": {
            "url": SOURCE_URL,
            "document_sha256": hashlib.sha256(source_path.read_bytes()).hexdigest(),
            "retrieved_on": RETRIEVED_ON,
            "licence_note": (
                "The ASVS is published under CC BY-SA 4.0. This pack is an adaptation of it (a paraphrase, with our "
                "own review questions), distributed in the riskrated-owasp package under CC BY-SA 4.0; see LICENSE "
                "and ATTRIBUTION.md there. It stores no ASVS text: it keeps a letters-only fingerprint of each "
                "requirement. document_sha256 is the hash of 5.0/docs_en/OWASP_Application_Security_Verification_"
                f"Standard_5.0.0_en.json at tag {SOURCE_TAG} (commit {SOURCE_COMMIT}) in github.com/OWASP/ASVS."
            ),
        },
        "id_verification": {
            "status": "verified",
            "method": (
                "A script compared every requirement id, its level and its chapter with the pinned source JSON "
                f"({len(reqs)} requirements: L1 {levels[1]}, L2 {levels[2]}, L3 {levels[3]}); each clause's "
                "source_sha256 was computed from the source text by the same script."
            ),
            "verified_by": "script (tools/build_asvs_pack.py), not a practitioner",
            "verified_on": RETRIEVED_ON,
        },
        "review": {
            "practitioner_review": "none",
            "note": (
                "Until a practitioner signs off, every paraphrase, review question, context mapping, nature and monitor is UNVERIFIED. "
                "The paraphrases and questions were written by AI agents and checked by script only for "
                "completeness, length and for not repeating the source's wording."
            ),
        },
        "default_scoring": "impact-led-v2",
        "source_inventory": {"count": len(reqs), "ids": [r["id"] for r in sorted(reqs, key=lambda r: _sort_key(r["id"]))]},
        "groups": [{"id": "ASVS", "title": "OWASP ASVS 5.0.0"}],
        "practices": chapters,
        "non_claims": [
            "riskrated is an aid for software auditors and operations auditors. It reports coverage data and gaps. It does not certify, attest or claim that anyone complies with the OWASP ASVS or reaches any ASVS level.",
            "Some clauses have an encoded monitor that checks part of the clause on code, configuration or tests; the rest are judgment clauses, where riskrated shows facts and a review question and a person decides. No clause result, from a monitor or from a person's answer, means compliance with a requirement. The natures and the monitors are unreviewed.",
            "The level in each title (L1, L2, L3) is the level the ASVS gives the requirement. The pack does not pick a target level for a project; the project does.",
            "Evidence found by an automated collector is evidence about the project's tests, register and decisions. It is not evidence that an application is free of a weakness.",
            "A paraphrase is not the standard. Where the wording matters, read the OWASP original.",
        ],
    }
    return pack, constitution


def dump(path: Path, header: str, data: dict[str, Any]) -> None:
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110, default_flow_style=False)
    path.write_text(header + body, encoding="utf-8")


CLAUSE_START = re.compile(r"(?m)^(?=- id: )")
ANCHOR = re.compile(r"(?m)(?<=[ :-])([&*])(id\d+)(?=[ \t]*$)")


def clause_blocks(text: str) -> dict[str, str]:
    """The text of each clause in a constitution file, by id."""
    return {re.match(r"- id: (\S+)", b).group(1): b for b in CLAUSE_START.split(text)[1:]}  # type: ignore[union-attr]


def _rename_anchors(cid: str, old_block: str, new_block: str) -> str:
    """`old_block` with its anchor names changed to the ones `new_block` (the same clause, rebuilt) uses."""
    old_names, new_names = ANCHOR.findall(old_block), ANCHOR.findall(new_block)
    if [m for m, _ in old_names] != [m for m, _ in new_names]:
        sys.exit(f"{cid}: the kept clause's anchors and aliases differ from the rebuilt ones; fix by hand")
    names: dict[str, str] = {}
    for (_, was), (_, now) in zip(old_names, new_names, strict=True):
        if names.setdefault(was, now) != now:
            sys.exit(f"{cid}: anchor {was} maps to two names")
    return ANCHOR.sub(lambda m: m.group(1) + names[m.group(2)], old_block)


def dump_constitution(path: Path, header: str, data: dict[str, Any], old_text: str | None) -> None:
    """Write the constitution. A kept (compiled) clause is copied from the old file as text, so its line
    wrapping and spelling survive, with only its anchor names (`&id001`, `*id001`) renamed to the ones
    this dump gave the same anchors. The result must load to exactly what the plain dump loads to."""
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110, default_flow_style=False)
    kept = {c["id"] for c in data["clauses"] if c["disposition"] in KEPT_DISPOSITIONS}
    old = clause_blocks(old_text) if old_text else {}
    head, *blocks = CLAUSE_START.split(body)
    out = [head]
    for block in blocks:
        cid = re.match(r"- id: (\S+)", block).group(1)  # type: ignore[union-attr]
        if cid in kept and cid in old:
            block = _rename_anchors(cid, old[cid], block)
        out.append(block)
    text = "".join(out)
    if yaml.safe_load(text) != yaml.safe_load(body):
        sys.exit("the kept clause text does not load to the same data as the rebuilt clause; fix by hand")
    path.write_text(header + text, encoding="utf-8")


HEADER = (
    "# SPDX-License-Identifier: CC-BY-SA-4.0\n"
    "# Adapted from the OWASP Application Security Verification Standard 5.0.0, (c) OWASP Foundation, CC BY-SA 4.0;\n"
    "# changed: paraphrased, review questions and context facts added. See ATTRIBUTION.md.\n"
    "# GENERATED by tools/build_asvs_pack.py from asvs-source/fragments; edit the fragments, not this file (compiled clauses and the nature fields are kept in this file; a rebuild copies them across and regenerates only the judgment clauses).\n"
)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("check", "build", "passages"):
        s = sub.add_parser(name)
        s.add_argument("--source", type=Path, required=True)
        if name == "check":
            s.add_argument("--chapters", default="", help="comma-separated, e.g. V1,V2 (default all)")
        if name == "passages":
            s.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    raw, reqs = load_source(args.source)
    if args.cmd == "check":
        chapters = {c.strip() for c in args.chapters.split(",") if c.strip()} or None
        wanted = [r for r in reqs if chapters is None or r["chapter"] in chapters]
        _frag, problems = check(reqs, chapters)
        for problem in problems:
            print(problem)
        print(f"{len(wanted)} requirements in scope, {len(problems)} problem(s)")
        return 1 if problems else 0
    if args.cmd == "passages":
        args.out.write_text(json.dumps({r["id"]: r["text"] for r in reqs}, indent=1), encoding="utf-8")
        print(f"wrote {args.out} ({len(reqs)} passages)")
        return 0
    pack, constitution = build(raw, reqs, args.source)
    PACK_DIR.mkdir(parents=True, exist_ok=True)
    constitution_path = PACK_DIR / "constitution.yaml"
    old_text = constitution_path.read_text(encoding="utf-8") if constitution_path.exists() else None
    dump(PACK_DIR / "pack.yaml", HEADER, pack)
    dump_constitution(constitution_path, HEADER, constitution, old_text)
    print(f"wrote {PACK_DIR} ({len(reqs)} clauses)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
