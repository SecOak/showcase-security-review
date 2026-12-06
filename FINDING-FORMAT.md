# Finding file format

One file per finding in `findings\`, named `<id>.md`, for example `F-07-001.md`.

Identifier: `F-<two-digit area number>-<nnn>`. `F` means finding; the two digits are the review area; the hundreds digit of `<nnn>` says where the finding came from and the last two digits are a running number. Example: `F-07-401` is the first finding in area 7 (data and databases) imported from an earlier configuration audit. Number ranges:

| Range | Source |
|---|---|
| 001–199 | Found by this review. In an area with two owners: the first owner's findings |
| 200–399 | Found by this review. In an area with two owners: the second owner's findings |
| 400–499 | Imported from an earlier environment configuration audit, if you have one |
| 500–599 | Imported from application security reviews |
| 600–699 | Imported from an identity and access assessment |
| 700–799 | Imported from the reviewer's own notes |
| 800–899 | Spare import block; the pages label it Application reviews |

Change the import blocks to match the sources you actually have. If you have no earlier work, only 001–399 are used.

Areas: 01 Network and internet exposure · 02 Active Directory and on-premises servers ·
03 Detection, logging and alerting · 04 Backup, recovery and incident readiness ·
05 Vendors and supply chain · 06 Email and collaboration · 07 Data and databases ·
08 People · 09 Applications and build chain · 10 Identity and privileged access ·
11 Azure platform · 12 Endpoints · 13 Artificial intelligence tooling · 14 Physical and site.

Targets: write your own numbered list of what matters most (see `PLAN.md`, "What matters most") and refer to the numbers here. A generic starting list: 1 Business system data · 2 Accounting ledger · 3 Directory and cloud identity control · 4 Backups · 5 Mail and files · 6 Card payment path · 7 Shared secret store · 8 Any host where coding agents run · 9 Payroll and staff data · 10 Ability to operate · 11 The findings register itself.

```markdown
---
id: F-07-001
title: <one plain sentence, full words, no abbreviations>
area: 7
date_found: 2025-01-15
imported_from: <source file path, and the source's own identifier if it has one; omit for a finding made by this review>
affected_assets: [<names only>]
targets: [1, 7]
drivers: [account takeover | ransomware | flaw exploitation | supply chain]
benchmark: <reference if there is one, else "to map">
rating: <Critical | High | Medium | Low | Informational>, provisional
paths: []
licence_tier: already licensed | configure | needs purchase | unknown
owner: <person or people who own the asset, or "unknown"; always people, never a side>
fix_side: <only where it is known which side must fix: our environment | vendor product | both; omit otherwise>
builder_extract: yes | no | unknown
status: open | accepted | fixed | settled
status_evidence: <what says so, with its date>
---

## What was found
<two to five sentences>

## Evidence
<how it was read. Never a secret value: location and name only.>

## Recommendation
<what to change>

## Rollback and before-state
<how to undo the fix, and the state recorded before it; or "to write">

## How the fix is verified
<the read that proves the fix; or "to write">
```

`builder_extract` marks findings that go into the extract handed to whoever builds the internal applications. The build scripts also read an optional `fix_signoff` field: who approved the fix and when.

Rules for every file:
- Never write a password, key, token, connection string or hash. Write where it is, never what it is.
- Full words, no abbreviations (product names excepted).
- Status is dated. For an imported finding it comes from the source; nothing is re-tested during import.
- A finding that records an accepted or deliberate decision gets `status: settled`.
