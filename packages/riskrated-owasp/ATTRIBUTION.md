# Attribution

`riskrated-owasp` is an **adaptation** of material published by the OWASP Foundation, and is
licensed under the [Creative Commons Attribution-ShareAlike 4.0 International
License](https://creativecommons.org/licenses/by-sa/4.0/) (CC BY-SA 4.0), the licence of the
originals. The full licence text is in `LICENSE`.

| Pack | Adapted from | Original licence |
|---|---|---|
| `owasp-api-top10` | [OWASP API Security Top 10, 2023 edition](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), OWASP API Security Project, source at github.com/OWASP/API-Security | CC BY-SA 4.0 |
| `owasp-asvs` | [OWASP Application Security Verification Standard 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0_release) (tag `v5.0.0_release`, commit `5cf9b032440be53ce345ab3c130fda46ba1ce7a2`, `5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.json`), OWASP ASVS project | CC BY-SA 4.0 |

Material from the OWASP Foundation, used under CC BY-SA 4.0. OWASP and the OWASP project names are
the Foundation's; this package is not endorsed by or affiliated with OWASP.

## What was changed

* The text of each risk is **paraphrased** in our own words (the pack holds a letters-only
  fingerprint of OWASP's one-sentence description, not the sentence).
* We **added** review questions (rubrics), "look for" and "gap" lists, and mappings from each
  risk to the checks riskrated can run. These additions are ours and are distributed under the
  same licence, because they sit in the same files as the paraphrase.
* Ids follow the originals (`API1:2023` to `API10:2023`; ASVS `V1.1.1` style, all 345 requirements
  of 5.0.0). ASVS titles are **our own short labels** with the requirement level appended, for
  example `(L2)`; the level is the original's.
* ASVS requirement text is **paraphrased** in each clause (at most 400 characters) and the
  verification question, "look for" and "gap" lists are ours. They were written by an AI model from
  the published text and checked by a script (`tools/build_asvs_pack.py`: coverage, length, and no run
  of six words copied from the source). No person has checked them for meaning. The pack holds a
  letters-only fingerprint of each requirement, not the requirement. The editable source is
  `asvs-source/fragments/*.yaml`; `pack.yaml` and `constitution.yaml` are generated from it.

## Why this is a separate package

riskrated's code is Apache-2.0. CC BY-SA 4.0 requires an adaptation to stay under CC BY-SA, and
Apache-2.0 is not a compatible licence for it, so the adaptation lives here, apart from the code.
riskrated reads these files as data; it is not an adaptation of them. If you copy, modify or
redistribute the files in `src/riskrated_owasp/packs`, keep this licence and this attribution, and
say what you changed.

This is a maintainers' reading of the licence, not legal advice.
