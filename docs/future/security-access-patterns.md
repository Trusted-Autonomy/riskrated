# Security access patterns: out of scope today, needed for the SEC-adviser goal

Status: a note, not a plan. 2026-10-23. Nothing here is built.

riskrated reads a risk register, tests and Python source. Much of what an adviser's cybersecurity
and data-protection program is examined on is **access**: who can reach which system, repository
or data, how that is granted, reviewed and removed, and what is logged. That lives in identity
providers, GitHub and cloud settings, HR and compliance records, not in the code riskrated reads.
`rr check data-map` covers the declared data-to-vendor side only. These access patterns stay outside
the library's scope until someone decides otherwise, and they are listed so they are not lost.

## Patterns to cover (by whoever owns the program)

| Pattern | What an examiner-facing record would show |
|---|---|
| Joiner / mover / leaver | Dated record per change; access removed on exit across every org and tool |
| Periodic access review | Dated review of who holds access to restricted systems and source, with reviewer and outcome |
| Least privilege | Roles per system; no standing admin where read suffices |
| Authentication | MFA enforced for every account with access to restricted systems and source |
| Credentials and tokens | Inventory, owner, scope, expiry and rotation of PATs, API keys, app keys; no shared tokens |
| Information barriers | Which people and which AI agents may see which classes (MNPI walls); crossing records |
| Machine and agent access | AI coding agents and CI identities scoped like people, with the same data-class limits |
| Break-glass | Rare, logged, time-boxed elevated access with after-the-fact review |
| Access logging | Who read or changed classified data, retained per the recordkeeping policy |
| Vendor and contractor access | Time-bound, scoped, covered by the vendor approval in the data map |

## What riskrated could read later (an option, not a commitment)

A collector could read settings through an API and report facts, as `rr plan` collectors do for
register data: org 2FA enforcement, base repository permission, outside collaborators per
repository, fine-grained-token policy, branch protection on protected branches. It would report
`ok`, `gap` or `unavailable`, never "compliant", and would need a read-only credential, which is
itself an access pattern to govern.

## Decisions that belong to the compliance owner, not to this library

Which of the above the firm's written policies require, at what cadence, and what counts as
sufficient evidence. riskrated can report that a dated record exists and is recent (the planned
evidence-over-period hook); it cannot say the review was adequate.
