#!/usr/bin/env python3
"""Independent oracle for the riskrated phase 1b gates (plan 01 section 5.3-5.7, plan 02 T10).

Standalone: standard library only, never imported by the riskrated package, and it shares no code
or data model with it. It restates the gate contracts from the plan in its own words and judges a
frozen corpus case. Schemas are provisional v1.

    python oracle/check_v2.py <case-dir>   -> {"scoring": "red|green", "profile": ..., ...}

Case dir: riskrated.toml, register.yaml and requirements.yaml (both JSON text),
riskrated.decisions.lock.json, riskrated.baseline.json (the head's own baseline file),
base/riskrated.baseline.json (the protected base), run-record.json, server/ (frozen evidence:
collected.txt = `pytest --collect-only -q` listing, scenarios.txt, tests/*.py), and optionally
report.md. A `report` verdict is given only when report.md exists.

What the oracle independently recomputes for the baseline gate: every control-baseline component
except `bands` (constant: compared base vs head file) and the per-cell *details* of the profile
(only HR/R/NA levels are compared; targets and reserved attributes are not). The oracle never
runs pytest, never imports the package, and treats any unreadable input as red (fail closed).
"""
import hashlib
import json
import re
import sys
import tomllib
from datetime import date
from pathlib import Path

TIERS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
CLASSES = ("I1", "I2", "I3", "I4")
FLOOR = {"I1": 0, "I2": 1, "I3": 2, "I4": 3}
MATRIX = {
    "I1": ["LOW", "LOW", "LOW", "LOW", "MEDIUM"],
    "I2": ["MEDIUM", "MEDIUM", "MEDIUM", "HIGH", "HIGH"],
    "I3": ["HIGH", "HIGH", "HIGH", "CRITICAL", "CRITICAL"],
    "I4": ["CRITICAL"] * 5,
}
DETECT = {"D1": 0, "D2": 0, "D3": 1}
CLOSURE = {None: 0, "unmitigated": 0, "time-bomb": 0, "proposed": 0, "open": 0, "partial": 1,
           "accepted-risk": 2, "covered": 3}
LEVEL = {"NA": 0, "R": 1, "HR": 2}
GATED = ("requirement_tests", "verification_tests", "validation_scenarios")
LAYER_OF = {"verification_tests": "verification", "validation_scenarios": "validation"}
COMPONENTS = ("bands", "config", "decision_lock", "gate", "layers", "mode", "profile", "ratchet",
              "register_source", "requirements", "rows", "run", "scoring")
BEGIN = "<!-- rr:attestation:begin -->"


CONTROL_KEYS = (
    "Project", "Report version", "Generator", "Register", "Register SHA-256", "Config SHA-256",
    "Control baseline SHA-256", "Baseline check", "Source commit", "Working-tree fingerprint",
    "Scoring model", "Method-table profile", "Adoption stage", "Evidence status", "Verdict",
)
ROW = re.compile(r"^\| ([^|]+?) \| (.*) \|$")


def control_table(body):
    """The Document control table as a dict, or None when the body is not exactly one such table.

    Only that table is read: a repeated field, a second heading, or a control-looking row
    elsewhere (free text that reached the report) makes the whole report red."""
    lines = body.split("\n")
    heads = [i for i, line in enumerate(lines) if line == "## Document control"]
    if len(heads) != 1:
        return None
    i = heads[0] + 1
    while i < len(lines) and not lines[i].startswith(("|", "#")):
        i += 1
    start, fields = i, {}
    while i < len(lines) and lines[i].startswith("|"):
        m = ROW.match(lines[i])
        if m and m.group(1) not in ("Field", "---"):
            if m.group(1) in fields:
                return None
            fields[m.group(1)] = m.group(2)
        i += 1
    for j, line in enumerate(lines):
        m = ROW.match(line)
        if not start <= j < i and m and m.group(1) in CONTROL_KEYS:
            return None
    return fields


def strict_json(path):
    def no_dups(pairs):
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("duplicate key")
        return dict(pairs)
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=no_dups)


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha(value):
    return hashlib.sha256(canon(value).encode("utf-8")).hexdigest()


def band(score):
    if score >= 12:
        return "CRITICAL" if score >= 20 else "HIGH"
    return "MEDIUM" if score >= 6 else "LOW"


# ------------------------------------------------------------------------------ inputs

def load(case):
    toml_bytes = (case / "riskrated.toml").read_bytes()
    cfg = tomllib.loads(toml_bytes.decode("utf-8"))
    scoring = cfg.get("scoring", {})
    if scoring.get("model") != "impact-led-v2":
        raise ValueError("this oracle judges impact-led-v2 corpora only")
    rows = strict_json(case / cfg["register"]["path"])
    reqs_path = cfg.get("requirements", {}).get("path")
    reqs = strict_json(case / reqs_path) if reqs_path else None
    lock_path = case / cfg.get("requirements", {}).get("lock", "riskrated.decisions.lock.json")
    lock = strict_json(lock_path) if lock_path.is_file() else None
    server = case / "server"
    return {
        "case": case, "toml_sha": hashlib.sha256(toml_bytes).hexdigest(), "cfg": cfg,
        "rows": rows, "reqs": reqs, "reqs_path": reqs_path, "lock": lock,
        "layers": cfg.get("layers", []),
        "collected": {x.strip() for x in (server / "collected.txt").read_text().splitlines()
                      if x.strip()},
        "scenarios": {x.strip() for x in (server / "scenarios.txt").read_text().splitlines()
                      if x.strip()},
    }


def matrix_of(cfg):
    table = cfg.get("scoring", {}).get("matrix")
    return {k: list(v) for k, v in table.items()} if table else MATRIX


def detect_of(cfg):
    return dict(cfg.get("scoring", {}).get("detectability", DETECT))


def tier_of(row, cfg):
    """Derived tier, or None when the ratings are unusable."""
    c, lik, det = row.get("impact_class"), row.get("likelihood"), row.get("detectability")
    if c not in CLASSES or type(lik) is not int or not 1 <= lik <= 5:
        return None
    if det is not None and (type(det) is not int or not 1 <= det <= 3):
        return None
    rank = TIERS.index(matrix_of(cfg)[c][lik - 1])
    if det is not None:
        rank = max(rank, min(FLOOR[c] + detect_of(cfg)[f"D{det}"], 3))
    return TIERS[max(rank, FLOOR[c])]


# ------------------------------------------------------------------------------ gates

def scoring_red(w):
    for r in w["rows"]:
        for key in ("rater", "rationale"):
            if not str(r.get(key) or "").strip():
                return True
        try:
            date.fromisoformat(r.get("rated_on") or "")
        except ValueError:
            return True
        tier = tier_of(r, w["cfg"])
        if tier is None:
            return True
        if band(r["score"]) != tier:
            return True
        for key in ("tier", "band"):
            if r.get(key) is not None and r[key] != tier:
                return True
    return False


def layer_named(w, name):
    return next((x for x in w["layers"] if x["name"] == name), None)


def profile_cells(cfg):
    return {t: {m: c["level"] for m, c in cells.items()}
            for t, cells in cfg.get("profile", {}).get("cells", {}).items()}


def profile_red(w):
    cells = profile_cells(w["cfg"])
    for r in w["rows"]:
        tier = tier_of(r, w["cfg"]) or band(r["score"])
        for method, level in cells.get(tier, {}).items():
            if level != "HR":
                continue
            if method in LAYER_OF:
                layer = layer_named(w, LAYER_OF[method])
                if layer is None or not any(e.startswith(layer["prefix"])
                                            for e in r.get("covering_tests") or []):
                    return True
            elif method == "requirement_tests":
                linked = [q for q in (w["reqs"] or []) if r["id"] in q.get("rows", [])]
                if not linked or any(not q.get("tests") for q in linked):
                    return True
            elif method == "layer_evidence":
                if any(not any(e.startswith(x["prefix"]) for e in r.get("covering_tests") or [])
                       for x in w["layers"]):
                    return True
    return False


def run_status(case):
    try:
        return {x["name"]: x["status"] for x in strict_json(case / "run-record.json")["layers"]}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def live_ref(w, entry):
    """True/False for a resolvable layer reference, None for an unknown prefix."""
    for layer in w["layers"]:
        if not entry.startswith(layer["prefix"]):
            continue
        ref = entry[len(layer["prefix"]):]
        if layer["kind"] == "manifest":
            return layer["name"], ref in w["scenarios"]
        ref = ref.removeprefix(layer.get("root", ".") + "/")
        if "::" in ref:
            ok = ref in w["collected"] or any(c.startswith(ref + "[") for c in w["collected"])
        else:
            ok = ref in {c.split("::")[0] for c in w["collected"]}
        return layer["name"], ok
    return None


def tags_of(w):
    found = []
    for layer in w["layers"]:
        if layer["kind"] != "pytest":
            continue
        for path in sorted((w["case"] / "server").rglob("test_*.py")):
            found += re.findall(r"mark\.req\(\s*[\"']([^\"']+)[\"']", path.read_text())
    return [t.removeprefix("req:").strip() for t in found]


def requirements_red(w):
    reqs = w["reqs"]
    if reqs is None:
        return True
    ids = {q["id"] for q in reqs}
    rows = {r["id"] for r in w["rows"]}
    decisions = None if w["lock"] is None else {d["id"] for d in w["lock"]["decisions"]}
    status = run_status(w["case"])
    for q in reqs:
        if not q.get("rows") and not q.get("decisions"):
            return True
        if any(x not in rows for x in q.get("rows", [])):
            return True
        if decisions is not None and any(x not in decisions for x in q.get("decisions", [])):
            return True
        if not q.get("tests"):
            return True
        resolved = []
        for entry in q["tests"]:
            hit = live_ref(w, entry)
            if hit is None or not hit[1]:
                return True
            resolved.append(hit[0])
        seen = [status.get(n, "unknown") for n in resolved]
        if "passed" not in seen and not all(s == "not-run" for s in seen):
            return True
    return any(t not in ids for t in tags_of(w))


def req_links_red(w):
    if w["lock"] is None:
        return True
    ids = None if w["reqs"] is None else {q["id"] for q in w["reqs"]}
    for d in w["lock"]["decisions"]:
        cited = [str(x).removeprefix("req:").strip() for x in d.get("requirement_ids") or []]
        if any(not c for c in cited):
            return True
        cited = [c for c in cited if c != "UNASSIGNED"]
        if not cited or (ids is not None and any(c not in ids for c in cited)):
            return True
    return False


# ------------------------------------------------------------------------------ baseline

def live_components(w):
    cfg = w["cfg"]
    case = w["case"]
    rows = {r["id"]: {"score": r["score"], "tier": tier_of(r, cfg) or band(r["score"]),
                      "status": r.get("status"), "impact_class": r.get("impact_class")}
            for r in w["rows"]}
    reqs = None
    if w["reqs"] is not None:
        reqs = {q["id"]: {"rows": sorted(q.get("rows", [])), "tests": sorted(q.get("tests", [])),
                          "decisions": sorted(q.get("decisions", []))} for q in w["reqs"]}
    lock = None
    if w["lock"] is not None:
        lock = {"criterion": w["lock"]["config"].get("criterion"),
                "decisions": {d["id"]: {"path": d["path"], "source_hash": d["source_hash"],
                                        "requirement_ids": sorted(d.get("requirement_ids") or [])}
                              for d in w["lock"]["decisions"]}}
    ratchet = case / "riskrated.ratchet.json"
    accepted = sorted(strict_json(ratchet)["accepted"]) if ratchet.is_file() else []
    return {
        "config": {"sha256": w["toml_sha"]},
        "gate": {"min_score": cfg["gate"]["min_score"]},
        "register_source": {"path": cfg["register"]["path"], "format": cfg["register"]["format"]},
        "run": {"record": cfg.get("run", {}).get("record", ".riskrated/run-record.json")},
        "layers": {x["name"]: {"prefix": x["prefix"], "kind": x["kind"],
                               "root": x.get("root", "."),
                               "command": x.get("command", ["python", "-m", "pytest"])}
                   for x in w["layers"]},
        "mode": {"stage": cfg.get("mode", {}).get("stage", "enforce"),
                 "mutation": cfg.get("mode", {}).get("mutation", "off")},
        "scoring": {"model": "impact-led-v2", "matrix": matrix_of(cfg),
                    "detectability": detect_of(cfg)},
        "rows": rows,
        "requirements": {"path": w["reqs_path"], "items": reqs},
        "decision_lock": lock,
        "ratchet": {"accepted": accepted},
    }


def cmp(old, new):
    return "tight" if new > old else "loose" if new < old else None


def diff(name, old, new):
    """List of directions ('tight' | 'loose' | 'neutral') for one component, base -> live."""
    out = []
    if name == "gate":
        d = cmp(-old["min_score"], -new["min_score"])
        out += [d] if d else []
    elif name == "mode":
        if old["stage"] != new["stage"]:
            out.append("loose" if new["stage"] == "report-only" else "tight")
        if old["mutation"] != new["mutation"]:
            out.append("loose" if new["mutation"] == "off" else "tight")
    elif name == "scoring":
        if old["model"] != new["model"]:
            return ["loose"]
        for c in CLASSES:
            for a, b in zip(old["matrix"][c], new["matrix"][c], strict=True):
                out += [d for d in [cmp(TIERS.index(a), TIERS.index(b))] if d]
        for k in old["detectability"]:
            out += [d for d in [cmp(old["detectability"][k], new["detectability"][k])] if d]
    elif name == "profile":
        out += ["loose"] if old.get("selector") != new.get("selector") else []
        out += ["loose"] if old.get("layer_map") != new.get("layer_map") else []
        for t in sorted(set(old["cells"]) | set(new["cells"])):
            for m in sorted(set(old["cells"].get(t, {})) | set(new["cells"].get(t, {}))):
                a = LEVEL[old["cells"].get(t, {}).get(m, "NA")]
                b = LEVEL[new["cells"].get(t, {}).get(m, "NA")]
                out += [d for d in [cmp(a, b)] if d]
    elif name == "rows":
        for rid in sorted(set(old) | set(new)):
            if rid not in new:
                out.append("loose")
            elif rid not in old:
                out.append("tight")
            else:
                a, b = old[rid], new[rid]
                out += [d for d in [cmp(a["score"], b["score"]),
                                    cmp(TIERS.index(a["tier"]), TIERS.index(b["tier"]))] if d]
                if a["status"] != b["status"]:
                    if a["status"] not in CLOSURE or b["status"] not in CLOSURE:
                        out.append("loose")  # a status outside the vocabulary cannot be ranked
                    else:
                        out.append(cmp(-CLOSURE[a["status"]], -CLOSURE[b["status"]]) or "neutral")
                if a["impact_class"] != b["impact_class"]:
                    both = a["impact_class"] in CLASSES and b["impact_class"] in CLASSES
                    if both:
                        out.append(cmp(CLASSES.index(a["impact_class"]),
                                       CLASSES.index(b["impact_class"])) or "neutral")
                    else:
                        out.append("loose" if b["impact_class"] is None else "neutral")
    elif name == "layers":
        for n in sorted(set(old) | set(new)):
            out.append("loose" if n not in new else "tight" if n not in old
                       else "loose" if old[n] != new[n] else "neutral")
    elif name == "requirements":
        if old["path"] != new["path"]:
            out.append("loose" if old["path"] else "tight")
        a, b = old["items"], new["items"]
        if a is not None and b is None:
            out.append("loose")
        elif a is None and b is not None:
            out.append("tight")
        elif a is not None and b is not None:
            for rid in sorted(set(a) | set(b)):
                if rid not in b:
                    out.append("loose")
                elif rid not in a:
                    out.append("tight")
                else:
                    for k in ("rows", "tests", "decisions"):
                        out += ["loose"] if set(a[rid][k]) - set(b[rid][k]) else []
                        out += ["tight"] if set(b[rid][k]) - set(a[rid][k]) else []
    elif name == "decision_lock":
        if old is None and new is None:
            return []
        if new is None:
            return ["loose"]
        if old is None:
            return ["tight"]
        if old["criterion"] != new["criterion"]:
            order = ("masking", "unique-cause")
            both = old["criterion"] in order and new["criterion"] in order
            out.append(cmp(order.index(old["criterion"]), order.index(new["criterion"]))
                       or "neutral" if both else "loose")
        for d in sorted(set(old["decisions"]) | set(new["decisions"])):
            if d not in new["decisions"]:
                out.append("loose")
            elif d not in old["decisions"]:
                out.append("tight")
            elif set(old["decisions"][d]["requirement_ids"]) - set(
                    new["decisions"][d]["requirement_ids"]):
                out.append("loose")
    elif name == "ratchet":
        out += ["loose"] * len(set(new["accepted"]) - set(old["accepted"]))
        out += ["tight"] * len(set(old["accepted"]) - set(new["accepted"]))
    else:  # register_source, run: any change is a loosening
        out.append("loose")
    return out


def levels(value):
    return {"selector": value.get("selector"), "layer_map": value.get("layer_map"),
            "cells": {t: {m: c["level"] for m, c in cells.items()}
                      for t, cells in value["cells"].items()}}


def valid_records(records):
    keys = {"id", "component", "to_sha256", "approver", "reason", "date"}
    good = []
    for r in records:
        if not isinstance(r, dict) or set(r) != keys:
            return None
        if not all(isinstance(r[k], str) and r[k].strip() for k in keys):
            return None
        try:
            date.fromisoformat(r["date"])
        except ValueError:
            return None
        if r["component"] not in COMPONENTS:
            return None
        good.append(r)
    return good


def baseline_red(w):
    case = w["case"]
    try:
        base_file = strict_json(case / "base" / "riskrated.baseline.json")
        base = base_file["components"]
        head_path = case / "riskrated.baseline.json"
        if not head_path.is_file():
            return True
        head_file = strict_json(head_path)
    except (OSError, ValueError, KeyError):
        return True
    head = head_file["components"]
    if any(sha(c["value"]) != c["sha256"] for c in [*base.values(), *head.values()]):
        return True  # a hand-edited base or head file
    live = live_components(w)
    live_sha = {}
    for name in COMPONENTS:
        if name in ("bands", "profile"):
            continue
        live_sha[name] = sha(live[name])
        if head[name]["sha256"] != live_sha[name]:
            return True  # the head's own baseline file is stale
    if levels(head["profile"]["value"])["cells"] != profile_cells(w["cfg"]):
        return True
    live_sha["profile"] = head["profile"]["sha256"]
    live_sha["bands"] = head["bands"]["sha256"]
    if base["bands"]["value"] != head["bands"]["value"]:
        return True
    records = valid_records(head_file["change_records"])
    if records is None:
        return True
    # only a record that is NEW in this change can approve a loosening; one the base already
    # carries was spent on an earlier change
    records = [r for r in records if r not in base_file["change_records"]]
    changed = {n: [] for n in COMPONENTS}
    for name in COMPONENTS:
        if base[name]["sha256"] == live_sha[name] or name in ("bands", "config"):
            continue
        if name == "profile":
            old, new = levels(base[name]["value"]), levels(head[name]["value"])
            if old == new:
                continue  # only rationale/target/reserved details differ: not compared here
        else:
            old, new = base[name]["value"], live[name]
        changed[name] = diff(name, old, new) or ["loose"]  # an unprovable direction fails closed
    for name, directions in changed.items():
        if "loose" in directions and not any(
                r["component"] == name and r["to_sha256"] == live_sha[name] for r in records):
            return True
    return False


# ------------------------------------------------------------------------------ report

def report_red(w):
    text = (w["case"] / "report.md").read_text(encoding="utf-8")
    at = text.find(BEGIN)
    if at < 0:
        return True
    body = text[: at - 1] if text[at - 1: at] == "\n" else text[:at]
    block = text[at:]
    m = re.search(r"^digest_sha256: ([0-9a-f]{64})$", block, re.MULTILINE)
    if m is None or hashlib.sha256(body.encode("utf-8")).hexdigest() != m.group(1):
        return True
    fields = control_table(body)
    if fields is None:
        return True  # not exactly one well-formed Document control table
    if not fields.get("Evidence status", "").startswith("EVIDENTIAL"):
        return True
    if fields.get("Verdict") != "SUPPORTED":
        return True
    if not fields.get("Baseline check", "").startswith("EVALUATED"):
        return True  # control loosening was never evaluated for this report
    reg = hashlib.sha256((w["case"] / w["cfg"]["register"]["path"]).read_bytes()).hexdigest()
    if fields.get("Register SHA-256", "").strip("`") != reg:
        return True
    if fields.get("Config SHA-256", "").strip("`") != w["toml_sha"]:
        return True
    head = strict_json(w["case"] / "riskrated.baseline.json")["components"]
    digest = hashlib.sha256("\n".join(
        f"{n}:{head[n]['sha256']}" for n in sorted(head)).encode("utf-8")).hexdigest()
    return fields.get("Control baseline SHA-256", "").strip("`") != digest


GATES = {"scoring": scoring_red, "profile": profile_red, "requirements": requirements_red,
         "req-links": req_links_red, "baseline": baseline_red}


def judge(case):
    out = {}
    try:
        w = load(case)
    except (OSError, ValueError, KeyError, TypeError, tomllib.TOMLDecodeError):
        return {g: "red" for g in (*GATES, *(["report"] if (case / "report.md").exists() else []))}
    gates = dict(GATES)
    if (case / "report.md").is_file():
        gates["report"] = report_red
    for name, fn in gates.items():
        try:
            out[name] = "red" if fn(w) else "green"
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            out[name] = "red"
    return out


if __name__ == "__main__":
    print(json.dumps(judge(Path(sys.argv[1]))))
