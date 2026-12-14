"""Throwaway source check for the nist-ssdf pack (not part of the riskrated package).

Usage:  pdftotext -raw ssdf.pdf ssdf.txt      # NIST SP 800-218 v1.1, from nvlpubs.nist.gov
                                               # (-layout interleaves the table columns)
        python extract_passages.py ssdf.txt passages.json
        rr check standard nist-ssdf --passages passages.json

It pulls each task's statement out of the PDF text and writes {clause_id: statement}. The pack
stores only a fingerprint of each statement (sha256 of the NFKC-lowercased a-z-only text), so
`rr check standard --passages` can show the pack's ids and statements match the document without
the pack copying the text. passages.json is NOT committed: it is a verbatim extract. A person
checking the pack should run this against their own copy of the PDF.

The id list below is the set of CURRENT SSDF v1.1 task ids; it is hard-coded on purpose so a
change to the pack's clause set cannot silently change what is being checked.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

CURRENT = (
    "PO.1.1 PO.1.2 PO.1.3 PO.2.1 PO.2.2 PO.2.3 PO.3.1 PO.3.2 PO.3.3 PO.4.1 PO.4.2 PO.5.1 PO.5.2 "
    "PS.1.1 PS.2.1 PS.3.1 PS.3.2 PW.1.1 PW.1.2 PW.1.3 PW.2.1 PW.4.1 PW.4.2 PW.4.4 PW.5.1 "
    "PW.6.1 PW.6.2 PW.7.1 PW.7.2 PW.8.1 PW.8.2 PW.9.1 PW.9.2 RV.1.1 RV.1.2 RV.1.3 RV.2.1 "
    "RV.2.2 RV.3.1 RV.3.2 RV.3.3 RV.3.4"
).split()
TABLE = "Table 1: The Secure Software Development Framework (SSDF) Version 1.1"


def extract(text: str) -> dict[str, str]:
    body = text[text.index(TABLE) :]
    out: dict[str, str] = {}
    for cid in CURRENT:
        m = re.search(r"(?m)^" + re.escape(cid) + r":\s", body)
        if not m:
            raise SystemExit(f"task {cid} not found in the document text")
        seg = body[m.end() :]
        end = re.search(r"\n(Example 1:|[A-Z]{3,}[A-Z0-9]*: )", seg)
        if not end:
            raise SystemExit(f"could not find the end of the statement for {cid}")
        out[cid] = " ".join(seg[: end.start()].split())
    return out


if __name__ == "__main__":
    src, dest = Path(sys.argv[1]), Path(sys.argv[2])
    statements = extract(src.read_text(encoding="utf-8"))
    dest.write_text(json.dumps(statements, indent=1), encoding="utf-8")
    print(f"extracted {len(statements)} task statements -> {dest}")
