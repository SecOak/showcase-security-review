# Security review method

> **Showcase copy.** This is a sanitised example of my work, published for portfolio purposes.
> It is a snapshot, not an actively maintained project. Issues and pull requests are welcome but
> may not get a reply.
> Author: Zach Anger. Contact: zachanger@outlook.com · [zachanger.com](https://zachanger.com)

A method and a set of working files for a deep, read-only security review of a whole
environment: network, Active Directory and servers, detection, backup, vendors, email, data,
people, applications, identity, Azure, endpoints, artificial intelligence tooling and the
physical sites. It is published as a portfolio sample and is for a small information technology
team that wants to run its own internal review. It is written for two reviewers and a
Microsoft-centred environment. A single reviewer or another stack needs the sign-off rules and
check lists adapted.

This repository holds the method only. It contains no findings and describes no real
environment. Keep your own findings in a restricted, private copy.

## What is here

| Path | What it is |
|---|---|
| `PLAN.md` | The method: decisions to make, stages, the fourteen areas with their benchmarks and check lists, read-only traps, attack-path rating, outputs, verification |
| `FINDING-FORMAT.md` | The format of one finding file and the identifier scheme |
| `areas.json` | One row per area: owner, state, dates. The pages read it |
| `status.md` | The eleven foundation steps as a table. The status page reads it |
| `notes.json` | Running notes per piece of work: found, decided, changed, open |
| `settled.md` | Decisions made on purpose that the review must not raise again |
| `findings/` | One file per finding (empty here) |
| `paths/` | One file per attack path, written in Stage 3 (empty here) |
| `evidence/` | Reviewed extracts that support findings (empty here) |
| `reports/` | Area summary pages, `area-NN-summary-<date>.html` (empty here) |
| `questionnaires/` | Written questions for finance, the help desk and the insurance policy holder |
| `walk-through/` | The on-site checklist for each site |
| `scripts/` | Page builders, page templates and two read-only Active Directory read scripts |

The files `areas.json`, `status.md`, `notes.json` and `settled.md` are starter files holding placeholder values and no real data: fill them in for your own environment.

## How to start

1. Make a private copy and restrict it to the review team. In that copy, remove the block in `.gitignore` that ignores `findings/`, `paths/`, `evidence/` and `reports/`; it exists only so this public copy can never receive real findings.
2. Read `PLAN.md`. Make the rulings in "Decisions to make before starting" and write your own
   list under "What matters most".
3. Set owners in `areas.json`. The owner values `Lead` and `Second` are what the pages expect.
4. Work through the eleven Stage 0 steps and keep `status.md` current.
5. Run the areas in order. Each one follows the same loop: read, record findings, tag them,
   list mitigations and tests, write the area summary, review it together, sign off on fixes.

## Building the pages

The scripts need PowerShell 7. The plan page also needs pandoc.

```
pwsh scripts/build-status-page.ps1     # master-status.html: areas, foundation steps, findings, notes
pwsh scripts/build-review-page.ps1     # weekly-review.html: one section per area for the weekly meeting
pwsh scripts/build-plan-page.ps1       # plan-overview.html and plan-overview-second.html
pwsh scripts/build-plan-page.ps1 -Pandoc <full path to pandoc>
```

The pages are generated and ignored by git. Rebuild them after any change to the source files.
Some lists on the plan page (the starter task cards, the area cards) are written by hand
in `scripts/plan-page-template.html`; edit them there to match your split.

## The directory read scripts

Both scripts only read: they use `Get-AD*` reads, access control lists on directory objects, policy files on
the SYSVOL share, a pattern search of policy and logon script files (locations and counts only), service
state, event counts, a few registry values and one remote audit policy read, and they set nothing.
Both need a domain-joined Windows machine with the Active Directory module.

- `scripts/directory-read.ps1` works from a standard domain account.
- `scripts/directory-policy-reads.ps1` runs its directory and SYSVOL reads from a standard domain account. Its reads on the domain controller (the remote session, the Security log counts, service state and auditpol) need an administrator account there. An account that already holds Event Log Readers and Remote Management Users can open the session and count events, but cannot read the audit policy. Whatever cannot be read prints a message and the script carries on. Do not grant a role only to make these reads work.

Tell whoever watches your alerts first, and read each script before you run it.

## Rules that hold everywhere

- Read-only. The review changes nothing; fixes come after review and sign-off, with the rollback prepared first.
- Never write a password, key, token, connection string or hash anywhere in the repository. Write where it is, never what it is.
- Only review what you own or are authorised in writing to review.
- Signs of an actual intrusion stop the review of that area; see `PLAN.md`.

## Licence

Released under the [MIT License](LICENSE).
