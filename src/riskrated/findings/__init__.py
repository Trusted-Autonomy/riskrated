"""External-review findings: provenance, known-open evidence, fix verification, gap lists.

    rr findings import REPORT...      parse review reports into `riskrated.findings.json`
    rr findings status                findings x register rows x evidence, one view
    rr check findings                 the gate (gap types in `analysis.GAP_KINDS`)
    rr verify-fix FINDING             rerun the covering tests, record the commit
    rr gaps [--format t-sec|...]      the current gaps as a T-SEC style gap list

An aid for auditors: it reads what a reviewer wrote and what the register and the tests say,
and lists where they disagree. It never decides that a finding is closed; a human edits the
register. See docs/how-it-handles-findings.md.
"""
