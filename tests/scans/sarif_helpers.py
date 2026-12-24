"""Invented SARIF 2.1.0 shaped like what Semgrep, gosec, Trivy, CodeQL and osv-scanner write.

Every name, path, rule and snippet here is made up. Only the layout follows what each tool's
documentation says it emits (which keys carry the rule list, the tags, the snippet, the
severity); no real project output is copied.
"""

from __future__ import annotations

from typing import Any

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def sarif(*runs: dict[str, Any]) -> dict[str, Any]:
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": list(runs)}


def location(
    uri: str, line: int = 10, snippet: str | None = None, context: str | None = None,
    context_first: int | None = None,
) -> dict[str, Any]:
    region: dict[str, Any] = {"startLine": line, "endLine": line}
    if snippet is not None:
        region["snippet"] = {"text": snippet}
    phys: dict[str, Any] = {"artifactLocation": {"uri": uri}, "region": region}
    if context is not None:
        phys["contextRegion"] = {
            "startLine": context_first if context_first is not None else line - 1,
            "snippet": {"text": context},
        }
    return {"physicalLocation": phys}


def semgrep_run(
    results: list[dict[str, Any]] | None = None, rule_id: str = "python.lang.security.audit.sqli",
    **extra: Any,
) -> dict[str, Any]:
    """Semgrep: `Semgrep OSS` driver, tags such as `CWE-89: ...`, level from the rule severity."""
    run: dict[str, Any] = {
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": []}],
        "results": results if results is not None else [semgrep_result(rule_id)],
        "tool": {"driver": {
            "name": "Semgrep OSS", "semanticVersion": "1.99.0",
            "rules": [{
                "id": rule_id, "name": rule_id,
                "defaultConfiguration": {"level": "error"},
                "shortDescription": {"text": f"Semgrep Finding: {rule_id}"},
                "properties": {"precision": "very-high", "tags": [
                    "CWE-89: Improper Neutralization of Special Elements used in an SQL Command "
                    "('SQL Injection')", "OWASP-A03:2021 - Injection", "security"]},
            }],
        }},
    }
    run.update(extra)
    return run


def semgrep_result(
    rule_id: str = "python.lang.security.audit.sqli", uri: str = "server/src/app/db.py",
    line: int = 42, snippet: str | None = "    q = 'SELECT * FROM t WHERE id=' + uid",
    **extra: Any,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "fingerprints": {"matchBasedId/v1": "0f" * 16},
        "locations": [location(uri, line, snippet)],
        "message": {"text": "Detected SQL built by string concatenation."},
        "ruleId": rule_id, "ruleIndex": 0,
    }
    result.update(extra)
    return result


def gosec_run(results: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """gosec: `gosec` driver, CWE through `relationships` into a taxonomy named CWE."""
    default = [{
        "ruleId": "G201", "level": "warning",
        "message": {"text": "SQL string formatting"},
        "locations": [location("pkg/store/query.go", 31, "q := fmt.Sprintf(\"SELECT %s\", col)")],
    }]
    return {
        "tool": {"driver": {
            "name": "gosec", "version": "2.99.0",
            "rules": [{
                "id": "G201", "name": "SQL query construction using format string",
                "shortDescription": {"text": "SQL query construction using format string"},
                "properties": {"tags": ["security", "MEDIUM"], "precision": "medium"},
                "relationships": [{
                    "target": {"id": "89", "toolComponent": {"name": "CWE"}},
                    "kinds": ["superset"],
                }],
            }],
        }},
        "results": results if results is not None else default,
    }


def trivy_run(results: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Trivy: advisory ids as rule ids, `security-severity` on the rule, no code snippet."""
    default = [
        trivy_result("CVE-2099-0001", "left-pad 1.0.0 is vulnerable; fixed in 1.0.1"),
        trivy_result("CVE-2099-0002", "tiny-http 2.3.0 is vulnerable; fixed in 2.3.4"),
    ]
    return {
        "tool": {"driver": {
            "name": "Trivy", "fullName": "Trivy Vulnerability Scanner", "version": "0.99.0",
            "rules": [
                {"id": "CVE-2099-0001", "name": "LanguageSpecificPackageVulnerability",
                 "defaultConfiguration": {"level": "error"},
                 "properties": {"precision": "very-high", "security-severity": "7.5",
                                "tags": ["vulnerability", "security", "HIGH"]}},
                {"id": "CVE-2099-0002", "name": "LanguageSpecificPackageVulnerability",
                 "defaultConfiguration": {"level": "warning"},
                 "properties": {"precision": "very-high", "security-severity": "5.3",
                                "tags": ["vulnerability", "security", "MEDIUM"]}},
            ],
        }},
        "results": results if results is not None else default,
    }


def trivy_result(rule_id: str, text: str, uri: str = "web/package-lock.json") -> dict[str, Any]:
    return {
        "ruleId": rule_id, "ruleIndex": 0 if rule_id.endswith("1") else 1,
        "message": {"text": text},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": uri, "uriBaseId": "ROOTPATH"},
            "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 1},
        }, "message": {"text": uri}}],
    }


def codeql_run(results: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """CodeQL: `security-severity` and `external/cwe/cwe-089` tags on the rule, the code only in
    `contextRegion`, `partialFingerprints`, query packs under `tool.extensions`."""
    default = [{
        "ruleId": "py/sql-injection", "ruleIndex": 0, "level": "error",
        "message": {"text": "This query depends on a user-provided value."},
        "locations": [location(
            "server/src/app/db.py", 42,
            context="def find(uid):\n    q = 'SELECT * FROM t WHERE id=' + uid\n    return run(q)",
            context_first=41,
        )],
        "partialFingerprints": {"primaryLocationLineHash": "5b1c9d:1"},
    }]
    return {
        "tool": {
            "driver": {
                "name": "CodeQL", "organization": "GitHub", "semanticVersion": "2.99.0",
                "rules": [{
                    "id": "py/sql-injection", "name": "py/sql-injection",
                    "shortDescription": {"text": "SQL query built from user-controlled sources"},
                    "defaultConfiguration": {"level": "error"},
                    "properties": {"precision": "high", "security-severity": "9.8",
                                   "tags": ["security", "external/cwe/cwe-089",
                                            "external/cwe/cwe-090"]},
                }],
            },
            "extensions": [{"name": "codeql/python-queries", "semanticVersion": "9.9.9"}],
        },
        "results": results if results is not None else default,
    }


def osv_run(results: list[dict[str, Any]] | None = None, uri: str = "file:///ci/work/app/go.mod"
            ) -> dict[str, Any]:
    """osv-scanner: advisory id as rule id, a `file://` lockfile URI, no region, no snippet."""
    default = [{
        "ruleId": "GHSA-aaaa-bbbb-cccc",
        "message": {"text": "Package 'example.org/lib@v1.2.0' is vulnerable to "
                            "'GHSA-aaaa-bbbb-cccc'."},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
    }]
    return {
        "tool": {"driver": {
            "name": "osv-scanner", "version": "9.9.9",
            "rules": [{"id": "GHSA-aaaa-bbbb-cccc", "shortDescription": {"text": "GHSA-aaaa"},
                       "helpUri": "https://example.invalid/GHSA-aaaa-bbbb-cccc"}],
        }},
        "results": results if results is not None else default,
    }
