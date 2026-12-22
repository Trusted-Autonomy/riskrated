# ruff: noqa: E501
"""Build the `soc2-tsc` standard pack from hand-written fragments and the AICPA source PDF.

The source is the AICPA's "2017 Trust Services Criteria ... (With Revised Points of Focus - 2022)"
(TSP Section 100). It is copyrighted (all rights reserved), so this repository stores **no text of
it**: the fragments are our own paraphrases, and each clause carries a letters-only fingerprint of
the criterion statement, computed here from the PDF you supply and never written out as text.

    python3 scripts/build_soc2_pack.py extract --pdf tsc.pdf --out /tmp/passages.json   # needs pdftotext
    python3 scripts/build_soc2_pack.py check   --passages /tmp/passages.json [--categories CC1,CC2]
    python3 scripts/build_soc2_pack.py build   --pdf tsc.pdf --passages /tmp/passages.json

Fragments: scripts/soc2-source/fragments/*.yaml, a list of entries, one per criterion:
    id, disposition (judgment | compiled | out_of_scope), title, paraphrase, then
    judgment:      question, look_for[>=2], gap_signs[>=1], reviewer_role, context[hints from HINTS]
    compiled:      automated_scope, human_review (the mappings are fixed in COMPILED below)
    out_of_scope:  reason
The check refuses a paraphrase that shares a run of six words with the criterion statement.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
FRAGMENTS = ROOT / "scripts" / "soc2-source" / "fragments"
PACK_DIR = ROOT / "src" / "riskrated" / "standards" / "packs" / "soc2-tsc"
PACK_ID = "soc2-tsc"
RETRIEVED_ON = "2026-12-17"
MAX_PARAPHRASE = 400  # the loader caps at 420
SHINGLE = 6

# practice id -> (group id, title). The ids of the criteria are the source's.
CATEGORIES: dict[str, tuple[str, str]] = {
    "CC1": ("SEC", "Control environment"),
    "CC2": ("SEC", "Communication and information"),
    "CC3": ("SEC", "Risk assessment"),
    "CC4": ("SEC", "Monitoring activities"),
    "CC5": ("SEC", "Control activities"),
    "CC6": ("SEC", "Logical and physical access controls"),
    "CC7": ("SEC", "System operations"),
    "CC8": ("SEC", "Change management"),
    "CC9": ("SEC", "Risk mitigation"),
    "A1": ("AVL", "Availability"),
    "C1": ("CON", "Confidentiality"),
    "PI1": ("PIN", "Processing integrity"),
    "P1": ("PRV", "Privacy: notice and communication of objectives"),
    "P2": ("PRV", "Privacy: choice and consent"),
    "P3": ("PRV", "Privacy: collection"),
    "P4": ("PRV", "Privacy: use, retention and disposal"),
    "P5": ("PRV", "Privacy: access"),
    "P6": ("PRV", "Privacy: disclosure and notification"),
    "P7": ("PRV", "Privacy: quality"),
    "P8": ("PRV", "Privacy: monitoring and enforcement"),
}
GROUPS = [
    {"id": "SEC", "title": "Security (common criteria, required in every SOC 2 report)"},
    {"id": "AVL", "title": "Availability (optional category)"},
    {"id": "CON", "title": "Confidentiality (optional category)"},
    {"id": "PIN", "title": "Processing integrity (optional category)"},
    {"id": "PRV", "title": "Privacy (optional category)"},
]
# the criteria of the 2017 TSC (2022 points of focus): the inventory the pack must match exactly
EXPECTED_IDS = (
    [f"CC1.{n}" for n in range(1, 6)] + [f"CC2.{n}" for n in range(1, 4)]
    + [f"CC3.{n}" for n in range(1, 5)] + [f"CC4.{n}" for n in range(1, 3)]
    + [f"CC5.{n}" for n in range(1, 4)] + [f"CC6.{n}" for n in range(1, 9)]
    + [f"CC7.{n}" for n in range(1, 6)] + ["CC8.1", "CC9.1", "CC9.2"]
    + ["A1.1", "A1.2", "A1.3", "C1.1", "C1.2"] + [f"PI1.{n}" for n in range(1, 6)]
    + ["P1.1", "P2.1", "P3.1", "P3.2", "P4.1", "P4.2", "P4.3", "P5.1", "P5.2"]
    + [f"P6.{n}" for n in range(1, 8)] + ["P7.1", "P8.1"]
)
PREFIX = re.compile(r"^(CC[1-9]|A1|C1|PI1|P[1-8])\.")

FILES = "files_present"
HINTS: dict[str, dict[str, Any]] = {
    "security_policy": {"collector": FILES, "rationale": "A written security policy, threat model or SECURITY.md is a fact; whether it is current, approved or followed is for the reviewer.", "params": {"label": "security policy or threat model documents", "any_of": ["SECURITY.md", "*threat*model*", "*security*policy*", "docs/security*"]}},
    "privacy_docs": {"collector": FILES, "rationale": "Documents whose names mention privacy, retention or data-subject requests are a fact for the reviewer; the names say nothing about what they promise or whether the product does it.", "params": {"label": "privacy, retention or data-subject request documents", "any_of": ["*privacy*", "*retention*", "*dsar*", "*data*subject*", "*gdpr*", "*consent*"]}},
    "incident_docs": {"collector": FILES, "rationale": "Incident response plans, runbooks or post-incident reviews, by file name, are a fact for the reviewer; they do not show an incident was handled well.", "params": {"label": "incident response or runbook documents", "any_of": ["*incident*", "*runbook*", "*playbook*", "*postmortem*", "*post-mortem*"]}},
    "recovery_docs": {"collector": FILES, "rationale": "Backup, recovery or continuity documents, by file name, are a fact for the reviewer; they do not show a recovery was ever tested.", "params": {"label": "backup, disaster recovery or continuity documents", "any_of": ["*backup*", "*disaster*", "*recovery*", "*continuity*", "*restore*"]}},
    "monitoring_config": {"collector": FILES, "rationale": "Monitoring, alerting or tracing configuration files, by name, are a fact for the reviewer; they do not show what is alerted on or that anyone responds.", "params": {"label": "monitoring or alerting configuration", "any_of": ["*prometheus*", "*alert*rules*", "*grafana*", "*opentelemetry*", "*otel*", "*sentry*", "*datadog*"]}},
    "iac_files": {"collector": FILES, "rationale": "Infrastructure-as-code files are a fact: they show infrastructure is declared in the repository, not that it is configured securely.", "params": {"label": "infrastructure-as-code files", "any_of": ["*.tf", "*.tfvars", "Chart.yaml", "kustomization.yaml", "Dockerfile", "docker-compose*.yml", "*cloudformation*", "*.bicep"]}},
    "ci_config": {"collector": FILES, "rationale": "A CI or pipeline definition is a fact: it shows automated build or test steps are declared, not which are required before a change ships.", "params": {"label": "CI or pipeline definitions", "any_of": [".github/workflows/*", ".gitlab-ci.yml", "Jenkinsfile", ".circleci/*", "azure-pipelines.yml", "bitbucket-pipelines.yml"]}},
    "change_review_files": {"collector": FILES, "rationale": "A code-owners file or pull request template is a fact about declared review practice; it does not show reviews happened or were required.", "params": {"label": "code owners or pull request templates", "any_of": ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS", ".github/pull_request_template.md", "PULL_REQUEST_TEMPLATE.md", ".github/PULL_REQUEST_TEMPLATE/*"]}},
    "dependency_manifests": {"collector": FILES, "rationale": "A dependency manifest or lock file is a fact: it shows what is declared, and says nothing about whether the versions are safe or maintained.", "params": {"label": "dependency manifests or lock files", "any_of": ["requirements*.txt", "pyproject.toml", "poetry.lock", "uv.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "go.sum", "pom.xml", "gradle.lockfile", "Gemfile.lock", "composer.lock"]}},
    "sbom": {"collector": FILES, "rationale": "A software bill of materials file is a fact; its presence says nothing about whether it is complete or current.", "params": {"label": "software bill of materials", "any_of": ["*sbom*", "*.cdx.json", "*.spdx.json", "bom.xml"]}},
    "auth_tests": {"collector": FILES, "rationale": "Tests whose file names mention authentication, login, passwords or tokens are a fact for the reviewer; the names say nothing about which attacks they try.", "params": {"label": "authentication, password or token tests", "any_of": ["*test_*auth*", "*test_*login*", "*test_*password*", "*test_*token*", "*test_*mfa*", "*test_*otp*"]}},
    "access_control_tests": {"collector": FILES, "rationale": "Tests whose file names mention permissions, roles or access control are a fact for the reviewer; the names say nothing about which routes or objects they cover.", "params": {"label": "authorization or access-control tests", "any_of": ["*test_*authz*", "*test_*permission*", "*test_*access_control*", "*test_*rbac*", "*test_*role*", "*test_*forbidden*", "*test_*idor*", "*test_*tenant*"]}},
    "validation_tests": {"collector": FILES, "rationale": "Tests whose file names mention input validation, reconciliation or sanitization are a fact for the reviewer, not proof that every input is covered.", "params": {"label": "input validation or integrity tests", "any_of": ["*test_*validat*", "*test_*sanitiz*", "*test_*integrity*", "*test_*reconcil*", "*test_*checksum*", "*test_*schema*"]}},
    "crypto_tests": {"collector": FILES, "rationale": "Tests whose file names mention cryptography, keys or TLS are a fact for the reviewer; the names say nothing about algorithm or key choices.", "params": {"label": "cryptography, key or TLS tests", "any_of": ["*test_*crypto*", "*test_*encrypt*", "*test_*hash*", "*test_*tls*", "*test_*cert*", "*test_*signature*"]}},
    "logging_tests": {"collector": FILES, "rationale": "Tests whose file names mention logging, audit or error handling are a fact for the reviewer, not proof of what is or is not logged.", "params": {"label": "logging, audit or error-handling tests", "any_of": ["*test_*log*", "*test_*audit*", "*test_*error_handl*", "*test_*exception*"]}},
    "guards_tested": {"collector": "guards_tested", "rationale": "Checks in code are often boolean decisions. How many guard-shaped decisions are reached by a test is context for the reviewer; it does not say which decisions matter for this criterion."},
}

COMPILED: dict[str, list[dict[str, Any]]] = {
    "CC3.2": [
        {"collector": "register_rows", "role": "required", "suggest": True,
         "rationale": "A loaded risk register whose rows are rated is riskrated's record of identified and analysed risks to the code the register covers. It is not the entity-wide risk assessment the criterion asks about."},
    ],
    "CC4.1": [
        {"collector": "run_record", "role": "required", "suggest": True,
         "rationale": "A well-formed run record that names the current register and config shows that riskrated's checks were run and recorded; a person still decides whether that amounts to ongoing evaluation of internal control."},
        {"collector": "baseline_current", "role": "supporting", "suggest": False,
         "rationale": "A control baseline that matches the live gate settings shows the settings being evaluated have not drifted silently."},
    ],
    "CC8.1": [
        {"collector": "gate_configured", "role": "required", "suggest": True,
         "rationale": "A configured coverage gate, evidence layers and scoring model is riskrated's record of what testing a change to rated code must show."},
        {"collector": "coverage_gate", "role": "required", "suggest": True,
         "rationale": "Shows which rated risk rows cite evidence in every layer, so a change to them has tests behind it. It does not show a change was authorised or approved."},
        {"collector": "decision_lock_current", "role": "supporting", "suggest": False,
         "rationale": "A decisions lock that matches the scanned code shows changes to locked decisions are noticed."},
        {"collector": "baseline_current", "role": "supporting", "suggest": False,
         "rationale": "A control baseline that matches the live gate settings shows the change controls were not altered unnoticed."},
    ],
}

KEYS = {
    "judgment": {"id", "disposition", "title", "paraphrase", "question", "look_for", "gap_signs", "reviewer_role", "context"},
    "compiled": {"id", "disposition", "title", "paraphrase", "automated_scope", "human_review"},
    "out_of_scope": {"id", "disposition", "title", "paraphrase", "reason"},
}


NATURE_KEYS = ("nature", "nature_note", "candidate_monitor")


def existing_natures() -> dict[str, dict[str, Any]]:
    """`nature` fields of the pack on disk, by clause id. They are classifications of what a clause
    asks for, kept in the pack file (not in the fragments); a rebuild copies them across."""
    path = PACK_DIR / "constitution.yaml"
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {
        c["id"]: {k: c[k] for k in NATURE_KEYS if k in c}
        for c in data.get("clauses", [])
        if c.get("disposition") != "compiled"
    }


def warn_missing_natures(clauses: list[dict[str, Any]]) -> None:
    missing = [c["id"] for c in clauses if c["disposition"] != "compiled" and "nature" not in c]
    if missing:
        print(
            f"warning: {len(missing)} judgment/out_of_scope clause(s) have no nature yet "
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


def _sort_key(cid: str) -> tuple[int, int, int]:
    cat = PREFIX.match(cid).group(1)  # type: ignore[union-attr]
    return (list(CATEGORIES).index(cat), 0, int(cid.split(".")[1]))


# ---- extract

def extract(pdf: Path) -> dict[str, str]:
    text = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], check=True, capture_output=True, text=True).stdout
    lines = text.split("\n")
    pat = re.compile(r"^\s{0,14}((?:CC[1-9]\.\d+)|(?:A1\.\d)|(?:PI1\.\d)|(?:C1\.\d)|(?:P[1-8]\.[1-9]\d*))\s{2,}(\S.*)$")
    found: dict[str, str] = {}
    for i, line in enumerate(lines):
        m = pat.match(line)
        if not m:
            continue
        block = [m.group(2).strip()]
        j = i + 1
        while j < len(lines) and lines[j].strip():
            block.append(lines[j].strip())
            j += 1
        statement = re.sub(r"(\w)- (\w)", r"\1\2", " ".join(block))
        # the criterion is listed once with its points of focus; keep the first, longest statement
        if m.group(1) not in found or len(statement) > len(found[m.group(1)]):
            found[m.group(1)] = statement
    missing = sorted(set(EXPECTED_IDS) - set(found))
    extra = sorted(set(found) - set(EXPECTED_IDS))
    if missing or extra:
        sys.exit(f"extraction does not match the criteria inventory: missing {missing}, unexpected {extra}")
    return {cid: found[cid] for cid in EXPECTED_IDS}


# ---- fragments

def load_fragments(categories: set[str] | None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    problems: list[str] = []
    frags: dict[str, dict[str, Any]] = {}
    for path in sorted(FRAGMENTS.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        if not isinstance(data, list):
            problems.append(f"{path.name}: expected a list of entries")
            continue
        for item in data:
            cid = item.get("id") if isinstance(item, dict) else None
            if cid not in EXPECTED_IDS:
                problems.append(f"{path.name}: unknown or missing id {cid!r}")
            elif cid in frags:
                problems.append(f"{cid}: given twice")
            else:
                frags[cid] = item
    return frags, problems


def _s(problems: list[str], cid: str, item: dict[str, Any], key: str) -> str:
    v = item.get(key)
    if not isinstance(v, str) or not v.strip():
        problems.append(f"{cid}: {key} must be a non-empty string")
        return ""
    return v


def check(passages: dict[str, str], categories: set[str] | None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    frags, problems = load_fragments(categories)
    titles: dict[str, set[str]] = {}
    for cid in EXPECTED_IDS:
        cat = PREFIX.match(cid).group(1)  # type: ignore[union-attr]
        if categories is not None and cat not in categories:
            continue
        item = frags.get(cid)
        if item is None:
            problems.append(f"{cid}: no fragment")
            continue
        disp = item.get("disposition")
        if disp not in KEYS:
            problems.append(f"{cid}: disposition must be one of {sorted(KEYS)}")
            continue
        for k in sorted(set(item) - KEYS[disp]):
            problems.append(f"{cid}: key {k!r} is not allowed for {disp}")
        if disp == "compiled" and cid not in COMPILED:
            problems.append(f"{cid}: compiled needs mappings defined in COMPILED")
        if disp != "compiled" and cid in COMPILED:
            problems.append(f"{cid}: has compiled mappings in COMPILED but disposition {disp}")
        title = _s(problems, cid, item, "title")
        if len(title.split()) > 9:
            problems.append(f"{cid}: title is over 9 words")
        if title in titles.setdefault(cat, set()):
            problems.append(f"{cid}: title repeats another in {cat}")
        titles[cat].add(title)
        texts = [title, _s(problems, cid, item, "paraphrase")]
        if len(texts[1]) > MAX_PARAPHRASE:
            problems.append(f"{cid}: paraphrase is {len(texts[1])} chars (max {MAX_PARAPHRASE})")
        if disp == "judgment":
            texts.append(_s(problems, cid, item, "question"))
            _s(problems, cid, item, "reviewer_role")
            for key, minimum in (("look_for", 2), ("gap_signs", 1)):
                v = item.get(key)
                if not isinstance(v, list) or len(v) < minimum or not all(isinstance(x, str) and x.strip() for x in v):
                    problems.append(f"{cid}: {key} needs at least {minimum} non-empty strings")
                else:
                    texts.extend(v)
            for h in item.get("context") or []:
                if h not in HINTS:
                    problems.append(f"{cid}: unknown context hint {h!r}")
        elif disp == "compiled":
            texts.append(_s(problems, cid, item, "automated_scope"))
            texts.append(_s(problems, cid, item, "human_review"))
        else:
            texts.append(_s(problems, cid, item, "reason"))
        source_shingles = shingles(passages[cid])
        for t in texts:
            if shingles(t) & source_shingles:
                problems.append(f"{cid}: shares a run of {SHINGLE}+ words with the criterion: {t[:70]!r}")
                break
    return frags, problems


# ---- build

def build(passages: dict[str, str], pdf: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    frags, problems = check(passages, None)
    if problems:
        sys.exit("fragments are not ready:\n  " + "\n  ".join(problems[:40]))
    clauses: list[dict[str, Any]] = []
    natures = existing_natures()
    for cid in EXPECTED_IDS:
        f = frags[cid]
        disp = f["disposition"]
        clause: dict[str, Any] = {
            "id": cid,
            "practice": PREFIX.match(cid).group(1),  # type: ignore[union-attr]
            "title": f["title"].strip(),
            "paraphrase": f["paraphrase"].strip(),
            "source_sha256": fingerprint(passages[cid]),
            "id_status": "verified",
            "disposition": disp,
        }
        if disp != "compiled":
            clause.update(natures.get(cid, {}))
        if disp == "judgment":
            clause["rubric"] = {
                "question": f["question"].strip(),
                "look_for": [t.strip() for t in f["look_for"]],
                "gap_signs": [t.strip() for t in f["gap_signs"]],
                "reviewer_role": f["reviewer_role"].strip(),
            }
            context = []
            for n, hint in enumerate(f.get("context") or [], 1):
                spec = HINTS[hint]
                entry: dict[str, Any] = {"id": f"{cid}.c{n}", "collector": spec["collector"], "verification": "unverified", "rationale": spec["rationale"]}
                if "params" in spec:
                    entry["params"] = spec["params"]
                context.append(entry)
            if context:
                clause["context"] = context
        elif disp == "compiled":
            clause["automated_scope"] = f["automated_scope"].strip()
            clause["human_review"] = f["human_review"].strip()
            clause["mappings"] = [
                {"id": f"{cid}.m{n}", **{k: v for k, v in m.items() if k != "rationale"}, "verification": "unverified", "rationale": m["rationale"]}
                for n, m in enumerate(COMPILED[cid], 1)
            ]
        else:
            clause["reason"] = f["reason"].strip()
            clause["approver"] = "PENDING"
        clauses.append(clause)
    warn_missing_natures(clauses)
    counts = {d: sum(1 for c in clauses if c["disposition"] == d) for d in ("compiled", "judgment", "out_of_scope")}
    pack = {
        "schema": "rr-standard-pack", "schema_version": 1, "schema_status": "provisional",
        "id": PACK_ID, "version": "0.1.0",
        "title": "AICPA 2017 Trust Services Criteria (SOC 2), with revised points of focus 2022",
        "short_title": "SOC 2 TSC (2017/2022)",
        "status": "unreviewed-draft", "owner": "riskrated maintainers",
        "authority": "AICPA (Assurance Services Executive Committee), TSP Section 100",
        "edition": "2017 Trust Services Criteria (with revised points of focus 2022), as published 2023-09-30",
        "clause_id_pattern": r"^(CC[1-9]|A1|C1|PI1|P[1-8])\.[0-9]+$",
        "source": {
            "url": "https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022",
            "document_sha256": hashlib.sha256(pdf.read_bytes()).hexdigest(),
            "retrieved_on": RETRIEVED_ON,
            "licence_note": (
                "The criteria are copyrighted by the AICPA (all rights reserved) and are free to download with an AICPA account. "
                "This pack stores no AICPA text: each clause is our own paraphrase with a letters-only fingerprint of the "
                "criterion statement. The CC1 to CC5 criteria restate COSO (2013) principles; COSO is also copyrighted and is "
                "treated the same way. 'SOC 2' and 'AICPA' are marks of the AICPA; riskrated is not affiliated with or "
                "endorsed by the AICPA. This is the maintainers' reading, not legal advice; no counsel has reviewed it."
            ),
        },
        "id_verification": {
            "status": "verified",
            "method": (
                f"A script extracted the criterion statements from the PDF above with pdftotext and matched them to the "
                f"{len(EXPECTED_IDS)} criteria ids in its inventory (CC1 to CC9, A1, C1, PI1, P1 to P8); each clause's "
                "source_sha256 is computed from the extracted statement. Points of focus are not clauses."
            ),
            "verified_by": "script (scripts/build_soc2_pack.py), not a practitioner",
            "verified_on": RETRIEVED_ON,
        },
        "review": {
            "practitioner_review": "none",
            "note": (
                "Until a SOC 2 practitioner (a CPA or an assessor who has issued SOC 2 reports) signs off, every paraphrase, review "
                "question, mapping and out_of_scope reason is UNVERIFIED. They were written by AI agents and checked by script only "
                "for completeness, length and for not repeating the source's wording."
            ),
        },
        "default_scoring": "impact-led-v2",
        "source_inventory": {"count": len(EXPECTED_IDS), "ids": list(EXPECTED_IDS)},
        "groups": GROUPS,
        "practices": [{"id": p, "group": g, "title": t} for p, (g, t) in CATEGORIES.items()],
        "non_claims": [
            "riskrated is an aid for auditors and engineers. It reports coverage data and gaps. It does not certify, attest, or claim that anyone has a SOC 2 report, is SOC 2 compliant, or will pass an audit; only a licensed CPA firm issues a SOC 2 report.",
            f"A SOC 2 report is about an entity's controls over a defined system. Most criteria are organisational (governance, people, vendors, physical access, operations): {counts['out_of_scope']} of {len(clauses)} are out_of_scope here and {counts['judgment']} need a person's judgment. Only {counts['compiled']} have a compiled check, and each shows partial evidence only.",
            "A Type 2 report covers operating effectiveness over a period (often 3 to 12 months). riskrated reports the state of a repository at one time, and does not show that any control operated over a period.",
            "The criteria are the criteria only. The AICPA's points of focus are guidance and are not clauses in this pack; the entity's own control descriptions and its chosen categories are out of its view.",
            "Evidence from a collector is evidence about the project's tests, register and files. It is not evidence about the entity's people, premises, vendors or infrastructure.",
            "A paraphrase is not the criterion. Where the wording matters, read the AICPA original.",
        ],
    }
    return pack, {"schema": "rr-standard-constitution", "schema_version": 1, "pack": PACK_ID, "clauses": clauses}


HEADER = (
    "# GENERATED by scripts/build_soc2_pack.py from scripts/soc2-source/fragments; edit the fragments, not this file (the nature fields are kept in this file; a rebuild copies them across).\n"
    "# Paraphrases of AICPA criteria (copyright AICPA); no AICPA text is stored. UNVERIFIED: no practitioner has reviewed this pack.\n"
)


def dump(path: Path, data: dict[str, Any]) -> None:
    path.write_text(HEADER + yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110, default_flow_style=False), encoding="utf-8")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("extract")
    e.add_argument("--pdf", type=Path, required=True)
    e.add_argument("--out", type=Path, required=True)
    c = sub.add_parser("check")
    c.add_argument("--passages", type=Path, required=True)
    c.add_argument("--categories", default="")
    b = sub.add_parser("build")
    b.add_argument("--pdf", type=Path, required=True)
    b.add_argument("--passages", type=Path, required=True)
    args = p.parse_args()
    if args.cmd == "extract":
        passages = extract(args.pdf)
        args.out.write_text(json.dumps(passages, indent=1), encoding="utf-8")
        print(f"wrote {args.out} ({len(passages)} criteria)")
        return 0
    passages = json.loads(args.passages.read_text(encoding="utf-8"))
    if args.cmd == "check":
        cats = {x.strip() for x in args.categories.split(",") if x.strip()} or None
        _f, problems = check(passages, cats)
        for pr in problems:
            print(pr)
        print(f"{len(problems)} problem(s)")
        return 1 if problems else 0
    pack, constitution = build(passages, args.pdf)
    PACK_DIR.mkdir(parents=True, exist_ok=True)
    dump(PACK_DIR / "pack.yaml", pack)
    dump(PACK_DIR / "constitution.yaml", constitution)
    print(f"wrote {PACK_DIR} ({len(EXPECTED_IDS)} clauses)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
