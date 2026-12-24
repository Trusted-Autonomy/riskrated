# riskrated-owasp

OWASP standard packs for [riskrated](https://github.com/Trusted-Autonomy/riskrated): a paraphrase of
each OWASP item, a review rubric, and a mapping to the checks riskrated can run. Status: pre-release.
**Unreviewed draft: no practitioner has reviewed the paraphrases, rubrics or mappings.**

**Licence: CC BY-SA 4.0** (not riskrated's Apache-2.0). See `LICENSE` and `ATTRIBUTION.md`. It is a
separate package so that riskrated's code and this adapted content keep separate licences.

```bash
pip install riskrated-owasp        # or: pip install "riskrated[owasp]"
rr standard list                   # shows owasp-asvs and owasp-api-top10
rr plan recommend --standard owasp-asvs ...
```

riskrated finds the packs through the `riskrated.standards` entry point; nothing else to configure.
In `riskrated.toml` name the pack as you name the shipped ones (`owasp-asvs`, `owasp-api-top10`).

| Pack | Source | Status |
|---|---|---|
| `owasp-api-top10` | OWASP API Security Top 10, 2023 | unreviewed draft; 10 clauses, 1 compiled, 9 judgment |
| `owasp-asvs` | OWASP ASVS 5.0.0 | unreviewed draft, AI-written; 345 clauses (L1 70, L2 183, L3 92), 164 compiled (each a monitor over part of the clause) and 181 judgment, mappings UNVERIFIED |
