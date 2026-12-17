# Attribution

`riskrated-owasp` is an **adaptation** of material published by the OWASP Foundation, and is
licensed under the [Creative Commons Attribution-ShareAlike 4.0 International
License](https://creativecommons.org/licenses/by-sa/4.0/) (CC BY-SA 4.0), the licence of the
originals. The full licence text is in `LICENSE`.

| Pack | Adapted from | Original licence |
|---|---|---|
| `owasp-api-top10` | [OWASP API Security Top 10, 2023 edition](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), OWASP API Security Project, source at github.com/OWASP/API-Security | CC BY-SA 4.0 |

Material from the OWASP Foundation, used under CC BY-SA 4.0. OWASP and the OWASP project names are
the Foundation's; this package is not endorsed by or affiliated with OWASP.

## What was changed

* The text of each risk is **paraphrased** in our own words (the pack holds a letters-only
  fingerprint of OWASP's one-sentence description, not the sentence).
* We **added** review questions (rubrics), "look for" and "gap" lists, and mappings from each
  risk to the checks riskrated can run. These additions are ours and are distributed under the
  same licence, because they sit in the same files as the paraphrase.
* Ids and titles follow the originals (`API1:2023` to `API10:2023`).

## Why this is a separate package

riskrated's code is Apache-2.0. CC BY-SA 4.0 requires an adaptation to stay under CC BY-SA, and
Apache-2.0 is not a compatible licence for it, so the adaptation lives here, apart from the code.
riskrated reads these files as data; it is not an adaptation of them. If you copy, modify or
redistribute the files in `src/riskrated_owasp/packs`, keep this licence and this attribution, and
say what you changed.

This is a maintainers' reading of the licence, not legal advice.
