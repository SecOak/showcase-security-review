# Environment-wide security review: plan template

> A method for reviewing a whole small or mid-sized Microsoft-centred environment (Microsoft 365,
> Entra, Azure, on-premises Active Directory, site networks) with two reviewers and no outside
> obligation driving it. It names areas and checks only. Replace every role name and every
> "fill in" with your own facts before you start.

Roles used throughout:

| Role | Meaning |
|---|---|
| Lead reviewer | Owns the review, rules on open questions, approves anything that is not a plain read |
| Second reviewer | Owns the areas given to them, works in their own clone under their own sign-in |
| Database owner | Whoever administers the production databases; told before database reads, asked for read logins |
| Application builder | Whoever builds the internal applications; receives only the findings on what they built |
| Leadership | Hears once, at the end, in a one-page summary |

A session is one sitting of review work under one reviewer's sign-in, with or without a coding assistant doing the reads.

## Context

Attackers are moving faster on four fronts at once: faster exploitation of flaws, account
takeover, ransomware and extortion, and vendor or supply-chain compromise. The review goes
deeper than a configuration audit and ends in concrete mitigations and alerting that fit the
licensing already owned.

Earlier work, if any exists (configuration audits, identity assessments, application security
tests), is imported and not repeated. Areas already assessed get changes and misses only.

Benchmarks are chosen for how well they find and close real gaps, not to satisfy an auditor.

## Decisions to make before starting

Each row is a ruling the lead reviewer makes and dates. The right-hand column is the default
this method assumes.

| Decision | Default |
|---|---|
| Threat drivers | All four: faster flaw exploitation, account takeover, ransomware and extortion, vendor or supply chain |
| Depth | Read-only review plus safe, non-disruptive checks. Nothing that could disrupt users |
| Active testing | Not run in this review. A separate list of recommended active tests is produced for scheduling |
| Structure | By area; each area gets a benchmark pass and an attack-path pass; areas not assessed before go first; already-assessed areas get changes and misses only |
| Findings audience | The review team sees full findings as produced. The application builder sees only findings touching things they built, by separate extract. Leadership gets a summary after triage |
| Plan audience | The plan itself is shared with the wider team once the lead reviewer is happy with it. It lists areas and checks only and holds no findings |
| Findings home | A restricted repository: inheritance off, explicit access for the review team only. One file per finding. Any shared task list carries one pointer item with no detail |
| Pace | No deadline. Fixed area order, short status roll-up after each area. Both reviewers review each finished area together at a weekly meeting, from the status page; an area is closed only after that review |
| Network management | Strictly read-only. Read requests only, no exceptions, no configuration change of any kind during the review |
| Network management read route | A read-only account or read-only interface credential on whatever manages the firewalls, switches and wireless. Before any use, one change request is sent to prove it is refused; the test targets something harmless if it were to succeed (a label, removed immediately) and runs only after the lead reviewer approves it. If a read-only credential cannot be made, or the test is not refused: stop, do not use it, and work from configuration exports instead. Anything the read-only route does not expose is exported by hand by its administrator |
| Read identity | The reviewer's administrator account with reader roles activated per session through privileged identity management, in an isolated profile so no other sign-in on the same machine is affected |
| Read identity outside the cloud | Server and database reads run as the administrator account. Where it has no database login, the check is recorded as could not be read and a read-only login is requested from the database owner. A standard account is used only for the directory analysis (`scripts/directory-read.ps1`), the directory and policy-share reads of `scripts/directory-policy-reads.ps1`, and source control; the reads that script makes on the domain controller (remote session, Security log counts, service state, audit policy) need an administrator account there |
| Safe-check tooling | Tenant baseline tools (the read consent is recorded and removed afterwards); directory analysis (the people who watch alerts told beforehand); outside-in scan of your own public addresses; secret scanner and a configuration assessment tool on a sample (output masked) |
| Existing findings | All existing findings are imported into the restricted register so old and new chain together |
| Rating | Path-based. Each finding gets a provisional rating when its area runs and a final rating in Stage 3. Each finding also carries its benchmark reference and the threat driver it serves |
| Outside-in scan | Passive lookup first (public scan indexes and certificate logs; nothing is sent to your network). A light direct scan of only your own addresses follows, from a connection and at a time the lead reviewer chooses |
| Builder's extract | Findings tagged for the application builder are batched after each area; the lead reviewer reads the batch and hands over a separate extract. Anything rated Critical goes the same day |
| Area order | Detection and logging first, because every later area needs to know what is and is not seen |
| Fix timing | Fixes can go ahead after each area, once that area has been reviewed at the weekly meeting and both reviewers have signed off. The ranked roadmap is still built in Stage 4 and orders whatever is left; fixes already made appear in it as done. A Critical finding does not wait for the meeting: whoever finds it tells the other the same day, with its rollback plan, and the two sign off on the fix that day |
| Repeat | Built to run again. Every read is saved as a script in the restricted repository. A light pass each quarter re-runs the baseline tools and the changes-since checks; the full review repeats yearly, before licence renewal. Each week the known-exploited list is matched against the vulnerability inventory, and each month the passive outside-in lookup is repeated |
| Questions for people outside information technology | Written questionnaires (finance on bank-detail changes, the help desk on caller verification, the insurance policy holder). Answers are filed in the restricted repository |
| Site walk-through | The reviewers walk every site, fitted around existing visits. Site staff are not asked to assess themselves |
| Coding-agent host scan | If a host where coding agents run exists, the secret scan and the session-settings read on it cover every user's folders. The lead reviewer decides whether a date is announced beforehand. Only the file location of a hit is recorded, never content |
| Prices | Purchase items show the public list price, marked unconfirmed. Nobody outside is contacted by the review |
| Changes | The review changes nothing. Rollback is prepared before a fix is made, to a depth set by its blast radius |
| Fix sign-off | Findings come with suggested fixes. Both reviewers sign off on a fix before it is carried out; the person whose finding it is then carries it out |
| User impact | Every recommendation states what users would notice and is rolled out in steps: audit or report-only mode, then a pilot group, then everyone. The review also looks for friction that can be removed without losing security |
| Area summary page | Every area gets a one-page summary when its sessions finish, before its weekly review: `reports/area-NN-summary-<date>.html`. Sections: where it stands, what each session covered, the findings with rating and status, what was decided, what was changed, what is still open and who has it. The finding files stay the source |
| Status page | The finding files are the source. A script builds one table from them; nobody edits it by hand |

## Who runs what

Split the areas between the two reviewers. `areas.json` holds the split the pages show; the
default split is below.

| Piece | Owner |
|---|---|
| Area 1 network and internet exposure | Second |
| Area 2, on-premises servers half (patching, local administrators, unsupported hosts, payment machines) | Second |
| Area 2, directory half (directory analysis, tiering, legacy protocols, backup-related accounts) | Lead |
| Areas 5 vendors, 6 email and collaboration, 8 people, 13 artificial intelligence tooling | Second |
| Area 14 site walk-through | Second leads; lead joins where visits overlap |
| Area 4 backup, recovery and incident readiness | Lead; second watches |
| Areas 3, 7, 9, 10, 11, 12 | Lead |

One owner per area or part, so only one person's sessions write its findings. Each reviewer
works in their own clone under their own sign-in and pushes to the same restricted repository.
The same plan, read-only traps, settled list and finding format bind both. In an area with two
owners, the first owner's findings are numbered from 001 and the second owner's from 200.

A watcher follows an area without owning it: they read its findings and status as they land
and join its weekly review, but the owner alone runs the sessions and writes the findings, and
watching grants no extra access.

Reads run from an administrator account with reader roles activated for the session, never
from standing roles. The exceptions are the directory analysis and source control, which can
use a standard account.

## Rollback by blast radius

Each finding comes from the session with a suggested rating (Critical, High, Medium, Low or
Informational) and a suggested rollback tier for its fix (Small, Medium or Large), each with
its reason. A reviewer sets both, and may change the suggestion; the other agrees at sign-off.
If they disagree, the higher one applies.

| Tier | What it covers | What must exist before the fix |
|---|---|---|
| Small | One setting, one device or a handful of users; undone by setting it back | A one-line note of the value before and how to undo it |
| Medium | Many users or a shared service; the way back is known | Saved before-state snapshot, written rollback steps, pilot group first |
| Large | Sign-in, network, production data, or anything that could lock people out or stop business operations | Written rollback tested where it can be, a named window, both reviewers on hand, a stated stop condition |

## What matters most (targets the attack paths end at)

Name your own. A generic starting list:

1. Production business system data
2. The accounting ledger
3. Control of the directory and of the cloud identity tenant
4. Backups
5. Mailboxes and files
6. The card payment path
7. The shared secret store
8. Any host where coding agents run, and the access its sessions hold
9. Payroll and staff data
10. Ability to operate: the systems the business needs to trade staying up
11. The findings register itself, because it maps every weakness

## Stages

0. Foundation: confirm inventory, name what matters most, set up the findings register, approve the read-only tools
1. Unassessed areas
2. Re-baseline of assessed areas (changes and misses only, against current benchmark versions)
3. Attack paths: chain findings across areas for the four drivers
4. Outputs: findings register; mitigation and alerting roadmap sorted "already licensed / configure / must buy"; active-test list; leadership summary

## Areas and benchmarks

Fill in "Prior coverage" with None, Partial or Assessed. Check the benchmark versions against
the publishers' pages when you start; the ones below were current when this was written.

| # | Area | Prior coverage | Primary benchmarks |
|---|---|---|---|
| 1 | Network and internet exposure | fill in | CIS Controls 12–13; CISA Known Exploited Vulnerabilities |
| 2 | Active Directory and on-premises servers | fill in | CIS Windows Server; Microsoft security baselines; MITRE ATT&CK |
| 3 | Detection, logging and alerting | fill in | CIS Controls 8 and 13; MITRE ATT&CK coverage |
| 4 | Backup, recovery and incident readiness | fill in | CIS Control 11 and 17; NIST 800-61 revision 3; CISA ransomware guide |
| 5 | Vendors and supply chain | fill in | CIS Control 15; NIST Cybersecurity Framework 2.0 supply-chain category |
| 6 | Email and collaboration | fill in | CIS Microsoft 365 Foundations 7.0.0; CISA Secure Cloud Business Applications baselines |
| 7 | Data and databases | fill in | CIS SQL Server 2019 1.6.0 / 2022 1.3.0; CIS Control 3 |
| 8 | People | fill in | CIS Control 14 |
| 9 | Applications (internal and vendor) | fill in | OWASP Application Security Verification Standard 5.0.0; OWASP Top 10 2025 |
| 10 | Identity and privileged access | fill in | CIS Microsoft 365 Foundations 7.0.0; NIST 800-63 revision 4 |
| 11 | Azure platform | fill in | CIS Azure Foundations 7.0.0; Microsoft cloud security benchmark |
| 12 | Endpoints | fill in | CIS Windows 11 Enterprise 5.1.1; CIS Intune benchmark |
| 13 | Artificial intelligence tooling | fill in | OWASP Top 10 for Large Language Model Applications 2025; NIST Artificial Intelligence Risk Management Framework |
| 14 | Physical and site security (closets, shared or front-desk computers, payment terminal tampering where card payments are taken, visitor access) | fill in | NIST 800-53 physical protection family; Payment Card Industry requirement 9 as reference only |

Area 14 cannot be done from a session: the review produces a walk-through checklist per site
for a person to complete there, and records the returned answers.

Overall scoring: CIS Critical Security Controls 8.1, reported up through the NIST
Cybersecurity Framework 2.0 functions.

## Stage 0: foundation steps (in order)

`status.md` carries these eleven steps as a table; the status page reads it.

1. **Confirm the open facts** in "To confirm before relying on them". A tool whose licence
   does not allow internal company use is dropped and its checks are done by script.
2. **Restricted repository.** Inheritance off, explicit access for the review team only.
   Layout: `findings/`, `paths/`, `evidence/`, `reports/`, `questionnaires/`, `walk-through/`,
   `scripts/`, plus `settled.md`, `status.md`, `areas.json`, `notes.json`.
3. **Settled list.** Written into `settled.md` from the standing decisions; read by both
   reviewers before any area starts.
4. **Import existing findings** into the finding format with their current status. Nothing is
   re-tested during import.
5. **Owner map.** One row per asset: who owns it and who built it. This decides which findings
   go in the builder's extract.
6. **Inventory confirmations**, each a read-only check or a question: confirm the lists the later areas rely on (domains and forests, subscriptions, sites, payment devices, public names and addresses) and name the holder of every outside account the environment depends on.
7. **Read identity.** Reader roles activated on the administrator account for each session,
   signed in to an isolated profile folder so no other sign-in on the same machine is affected.
8. **Tools.** Installed to one fixed folder. Consents present before the baseline tools run
   are recorded; anything the tools add is removed afterwards and the removal checked.
9. **Network management read route.** The read-only credential is created and, once
   approved, the single refused-change test is run. Inbound forwarding rules, intrusion
   prevention settings and the administrator list are exported from the management interface.
10. **People steps.** The people who watch alerts are told the window for the directory
    analysis. The questionnaires are sent. The walk-through checklist is issued.
11. **Inputs located.** Environment reference, application review procedure, team rules,
    earlier assessments and their plans, any vulnerability baseline. A missing input stops the
    check that needs it; it is not guessed.

Stage 0 is done when the repository exists with the imported findings and the settled list,
a test read works under the reader roles, and the network management route is proven or the
fallback chosen. Area 3 may start as soon as the repository is locked, the settled list is
read and the test read works; the network management route and the tool installs gate only the areas
that use them.

## Tooling

Install everything to one fixed folder that survives a host rebuild, off the module path.
Record the state of each tool (downloaded, signature or checksum checked, first run tested)
in your own copy of this table.

| Tool | What it is used for | Areas | Who runs it |
|---|---|---|---|
| ScubaGear | Microsoft 365 settings against the CISA baselines (Entra ID, Exchange Online, Defender, SharePoint, Teams) | 10, 6 | The area owner; the lead reviewer grants and removes the read consent each time |
| Maester | Entra and Microsoft 365 tests, including the CIS Microsoft 365 Foundations sections | 10, 6 | The area owner; same consent rule |
| PingCastle | Active Directory health and risk report | 2, directory half | The half's owner; alert watchers told beforehand |
| Purple Knight | Second Active Directory assessment | 2, directory half | The half's owner |
| Microsoft Policy Analyzer and the Windows Server baselines | Compare server settings with Microsoft's security baselines | 2, servers half | The half's owner |
| CIS-CAT Lite | CIS Windows 11 benchmark on a sample of devices | 12 | The area owner |
| gitleaks | Secret scanner over repositories with history and over shares; location only | 9, 11, 13 | The area owner, from one named host |
| Outside-in scanner | Light direct scan of your own public addresses, after the passive lookup | 1 | The area owner, from a connection and at a time the lead reviewer chooses |

Rules learned during setup (versions are the ones these were seen on; re-check on yours):

- **ScubaGear 2.0.0 installer.** `Initialize-SCuBA` installs to the user profile. If you need
  a fixed install location, save its dependencies beside it instead. Never run
  `Reset-ScubaGearDependencies` on a shared machine: it removes module versions other scripts use.
- **ScubaGear and Maester need different versions of the Graph sign-in module** (2.25.0 at
  most for ScubaGear 2.0.0, 2.41.2 for Maester 2.3.0). Keep them in separate folders and run
  each tool in its own fresh shell.
- **Maester with Pester 6** needs the Pester setting `Run.FailOnNullOrEmptyForEach = $false`,
  because Pester 6 otherwise fails tests whose data list is empty.
- **ScubaGear permissions.** Global Reader is enough for Entra ID, Defender, Exchange Online,
  SharePoint and Teams, after an administrator consents once to seven read-only Graph scopes.
  Power BI and Power Platform need their own administrator roles; under the "use only access
  that already exists" rule those two are recorded as could not be read unless ruled otherwise.
- **Secret scanner runs always use `--redact` and log level info or warn, never debug or
  trace.** At trace level gitleaks 8.30.1 prints skipped candidates in the clear even with
  redaction on. Prove redaction against a planted fake secret before any real run and again
  after any version change.
- **Licences.** PingCastle's open source edition allows internal use by an organisation.
  Purple Knight shows its licence text on first launch: read it before use. CIS-CAT Lite does
  not cover Windows Server.
- **Defender for Cloud compliance view.** At the time of writing, it carried CIS Azure Foundations
  2.1.0 and 3.0 only; check which versions your tenant offers. Newer controls are checked by script.
- **A direct scanner may install a packet capture driver.** Decide where it runs before
  installing it on a shared host.
- **Tool reports** go to a folder only the runner can read.

## Read-only traps (binding on every area)

- **Use only access that already exists.** No role is granted to make a read possible. A check that needs more access is recorded as "could not be read" with the role it would need.
- **Reads that are really writes.** Never list storage account keys (read the key-access setting instead). Never turn on a compliance standard in Defender for Cloud; if a standard is not already assigned, that is recorded as a gap. Never trigger a consent, a reset or a sign-in prompt for someone else.
- **Consent for the baseline tools** is granted by the lead reviewer before the run and removed after. A session never grants it.
- **Automated response.** Before the direct outside-in scan and before the secret scan, check what endpoint protection would do automatically and be on hand for the window. Scans are throttled and run from one named host.
- **Secret scanner.** Redaction is switched on and proven against a planted fake secret before any real run. If the fake value appears in output, the run does not happen.
- **Network configuration material.** The read-only credential lives only in a protected store under its owner's sign-in. Configuration exports and backups from network equipment commonly contain secrets: they stay in a folder only that person can read, are parsed by a script that drops secret fields before anything is displayed, and never enter the repository.
- **Tool reports** (baseline tools, configuration assessment, directory analysis) are written to a folder only the person who ran them can read. Only reviewed extracts go into `evidence/`.
- **Review sign-in.** The isolated administrator profile is signed out at the end of every session so no token is left behind on the machine.
- **Personal and confidential material** (questionnaire answers, results about named people, insurance documents) is kept only in the restricted repository; its access list is the control.
- **Coding-agent host scan** runs only after the plan has been shared with the team.

## If the review finds signs of an actual intrusion

A weakness is a finding. Evidence that someone is or was inside (an unknown forwarding rule,
an unexplained credential on an application, a sign-in pattern that matches token replay) is
not. The session stops that area, tells the lead reviewer at once, touches nothing further on
the affected asset, and records what was seen and how. The lead reviewer decides on
containment and on calling the insurer's hotline. The review resumes only on their word.

## Area order and rough effort

Running order: 3 Detection (3 sessions) → 1 Network (3) → 2 Active Directory and servers (4) → 4 Backup and incident readiness (2) → 5 Vendors (2) → 8 People (1) → 11 Azure platform (1.5) → 10 Identity (2 to 3) → 6 Email and collaboration (3 to 4) → 7 Data and databases (4 to 5) → 12 Endpoints (2.5) → 9 Applications (7 to 9) → 13 Artificial intelligence tooling (2 to 3). Area 14 walk-through answers are recorded as they come in.

Each area runs in one of two modes, set from its "Prior coverage" entry. An area not assessed as a whole before gets its full check list (Stage 1). An area assessed before gets changes and misses since that assessment's date, and any part not assessed before gets the full check list (Stage 2). Stage 1 areas run first. The session counts are placeholders: estimate again once prior coverage is filled in.

Heavy reads on production systems run outside business hours, in a window named for that
session.

Every area follows the same loop: read → record findings (checked against the settled list)
→ tag targets, threat driver and benchmark reference → list mitigation and alerting
candidates by licence tier → list active tests to schedule → status roll-up → area summary
page → review at the weekly meeting → both sign off on the fixes that go ahead → builder's
extract if any finding belongs there.

## Per-area check lists

Reference numbers are CIS Critical Security Controls 8.1 safeguards unless stated;
"T" numbers are MITRE ATT&CK techniques.

### Area 3: Detection, logging and alerting

Log sources
- Every table in the main log workspace: volume, retention, and which identity log categories arrive or are off (8.2, 8.10)
- Microsoft 365 audit log: on, retention, whether it reaches a workspace (8.2)
- Azure Activity log reaching the workspace for every subscription (8.2)
- Windows Security event coverage per server, and which success and failure events are collected (8.5; T1003, T1021)
- Which sources arrive nowhere: compare the asset inventory with the sources seen in the workspace (8.9)

Rules and routing
- Inventory of every alert rule, action group and receiver, with channel (email, text, voice) (8.11)
- Alert schedules: whether any suppression window also silences security alerts
- Who is notified outside working hours, and how: per receiver, the channel and whether it sounds at night (asked of each receiver)
- Defender portal notifications, automated investigation, attack disruption and tamper protection state (T1562.001)
- Defender for Cloud plans per subscription and where its alerts go

Coverage map
- For each driver, 8 to 12 techniques most used against organisations like yours. Columns: driver, technique, log already collected that would show it, whether a detection exists, the gap, cheapest licence tier that closes it. One query per technique over the last 30 days proves the signal is present
- Account takeover: T1566.002, T1557, T1539, T1550.004, T1110.003, T1621, T1078.004, T1098.005, T1114.003, T1564.008, T1528, T1098.001
- Ransomware and extortion: T1133, T1219, T1078.002, T1003.001, T1021.001, T1059.001, T1484.001, T1562.001, T1490, T1486, T1567.002
- Faster flaw exploitation: T1190, T1133, T1210, T1068, T1505.003, T1203, T1105, T1046
- Vendor or supply chain: T1199, T1195.002, T1078.004 (guests), T1219, T1550.001, T1098.003, T1072, T1556.007

Use
- Who looks at the Defender portal and identity risk reports, and how often
- Who responds outside working hours and at weekends, and how long an alert would wait (17.4)
- Retention against what an investigator or the insurer would need

Hazards: action-group addresses and connection strings are secrets (names only); disabled rules stay disabled; locked resource groups untouched.

### Area 1: Network and internet exposure

Internet edge
- Passive lookup of all your public addresses and names, then the light direct scan (7.6, 18.2; T1190, T1133)
- Inbound forwarding rules from the network configuration export, compared with what the scan sees (4.4, 13.4)
- Every internet-facing server: allowed ports, TLS settings, management listeners, software version (16.11; T1190)
- Every remote desktop or vendor path reachable from the internet (13.5; T1133, T1021.001)

DNS
- Public zone export: records pointing at addresses you do not own; registrar account holder, multifactor and domain lock (4.9, 5.4; T1584.001)
- Internal zone: stale and wildcard records (1.1)

Tunnels and cloud filtering
- Tunnel cipher policy and key age (asked of the owner; the key is never read) (12.6, 3.10)
- What each site range can reach in the cloud: can camera, guest or phone segments reach domain controllers, databases or payment machines (3.12, 13.4; T1210)
- Subnets with no network security group; outbound default-allow (13.4)
- Flow log coverage and retention (13.6, 8.2)

Site segmentation and Wi-Fi (read-only credential or configuration exports only)
- Segment and zone map per site: payment, cameras, phones, printers, guest and special-purpose devices kept apart from each other and from server routes (3.12, 12.2, 12.4)
- Site-to-site reachability (13.4)
- Wi-Fi security mode, guest isolation, shared password age, rogue access point detection (12.6)
- Intrusion prevention mode and coverage (13.3, 13.8), from the configuration export
- Management plane: administrator list, multifactor on every administrator account, remote shell access to devices, firmware levels (5.4, 12.1, 12.3)
- Address assignment per site, and whether leases are logged (1.3)

Hazards: public addresses only, rate limited; fragile services get version detection only; no internal sweeps; printer panels are not signed in to; check whether endpoint device discovery actively probes fragile device segments.

### Area 2: Active Directory and on-premises servers

Two halves, one owner each: the directory half (directory analysis, tiering, legacy protocols, accounts that can reach backups) and the servers half (patch level and speed, local administrators, unsupported and unpatchable hosts, server baseline comparison, payment machines). `scripts/directory-read.ps1` and `scripts/directory-policy-reads.ps1` cover the scripted directory reads.

Directory-wide
- Full directory health tool run on the production domain as a standard account, as one check (4.1, 5.4; T1003.006, T1558.003)
- Any legacy domain or forest, if one remains: the same tool is run there, and trust direction and filtering are recorded (12.2; T1199)
- Service accounts open to ticket-cracking, password age, weak encryption types (5.2, 5.5; T1558.003, T1558.004)
- Replication rights, protected-object permissions, unconstrained delegation, age of the ticket-signing account password (5.4; T1003.006)
- Certificate services: present or not; if present, template weaknesses (4.1; T1649)

Tiering and administrator paths
- Who can log on to domain controllers and the directory synchronisation server; whether administrator accounts are used on shared hosts (5.4, 12.8; T1078.002)
- Directory synchronisation: sync account rights, single sign-on key rollover, treated as top tier or not (5.4; T1556.007)
- Who can edit Group Policy linked to domain controllers and servers; stored passwords in the policy share (3.3; T1484.001, T1552.006)

Legacy protocols
- Old authentication and name protocols, file-sharing version 1, signing and channel binding (CIS Windows Server benchmark; T1557.001)
- Print Spooler on domain controllers (4.8)

Servers
- Unsupported hosts, if any: who reaches them, who logs on, what they hold (2.2, 7.3; T1210)
- Local administrator password management coverage on servers; metadata only, never the passwords (4.7, 5.2; T1550.002)
- Database hosts as operating systems: who is administrator, service account rights (5.4)
- Patch level of every server, and patch speed: days from release to installed over the last six months; whether an emergency patch procedure exists (7.3, 7.4)
- Systems that cannot be patched quickly or at all (vendor-controlled applications and unsupported hosts): what isolates each one today (12.2, 13.4; T1210)
- Microsoft security baseline comparison on one domain controller and one application server
- Which domain accounts can delete backups or reach backup shares (11.3; T1490)
- Payment machines: local accounts, patch level, who can reach them

Hazards: the directory tool's reads can be flagged as reconnaissance, so run from a named machine in a recorded window with the alert watchers told first; no module that connects to every computer; old hosts get old-PowerShell-safe reads; no heavy reads in business hours.

### Area 4: Backup, recovery and incident readiness

Can backups be destroyed
- Vault immutability, soft delete, multi-user authorization; who can stop protection or change policy (11.3; T1490)
- Native database backups: which copies leave the host, whether the destination is immutable, who can delete (11.3)
- Microsoft 365 backup console: administrators, multifactor, deletion delay, connector rights (11.3)
- What any outside provider's rights mean for recovery

Coverage and integrity
- Coverage mapped against the targets (11.2)
- Checksums and restore verification (11.5); failure notice routing per product (11.1); any offline or separate copy (11.4)

Recovery plan
- Recovery order for the targets, with recovery time and data-loss targets for leadership to set (11.1)
- Active Directory forest recovery procedure

Incident readiness (NIST 800-61 revision 3; CISA ransomware guide)
- Written plan, roles, a communication channel that survives loss of Microsoft 365 (17.1–17.4)
- Isolation playbooks: isolate a device, revoke sessions, disable vendor access groups, close vendor remote access paths, cut tunnels, block remote-control tools (17.4)
- Insurance: hotline, panel firms, notification deadline, required controls (17.2)
- Printed contact list (17.2)

Hazards: nothing is ever restored over production; insurance and contract documents stay in the restricted repository.

### Area 5: Vendors and supply chain

- One row per outside party: access path, target reached, privilege, whose multifactor, last use, internal owner, contract security clause and breach-notice time (15.1, 15.2)
- Outside applications holding tenant-wide application permissions (15.4; T1528)
- Conditional Access coverage of guests; cross-tenant trust settings (6.3; T1078.004)
- Guest last sign-in and owner; what each vendor access group grants (5.3, 6.2; T1199)
- Remote access paths: vendor remote desktop, vendor support agent, remote-control tool account settings, network management cloud account, payment terminal management service (12.7, 13.5; T1133, T1219)
- Software update channels for each vendor product: who installs, is the installer checked (2.2; T1195.002)
- Account protection at the registrar, the website host, the DNS or content delivery provider and the password manager (6.5; T1584.002)
- Any payroll or finance integration: identity used, where the secret lives, what data flows (3.3)
- Your own accounts in outside services (payroll, bank portals, help desk, business-system vendor, card processor): sign-in method, multifactor, administrator count, shared sign-ins, removal when someone leaves (5.3, 6.3, 6.5)
- Whether any vendor sign-in or action is alerted (links to area 3); breach-notice terms and recent assurance reports

Hazards: guest lists are personal data; contracts are confidential.

### Area 8: People

- Training enrolment against all staff, non-office staff included; role-specific training for finance, information technology and executives (14.1, 14.9)
- Phishing-simulation history and reporting rate, by department only (14.2; T1566)
- Report button and who triages reports, how fast (14.6)
- Help desk verification for password and multifactor resets; reset methods allowed; who can reset administrators (5.2, 6.5, 14.3; T1656, T1621)
- Payment and bank-detail change process: call-back to a number on file, dual approval, change report; bank-side controls such as dual approval and positive pay (T1534)
- Voice cloning: a call-back or code-word rule for urgent requests that appear to come from executives or finance (14.3; T1656)
- Card acceptance, if any: the owner and date of the last Payment Card Industry self-assessment (asked of finance)
- Impersonation protection for executives and finance, outside-sender tag, lookalike domains (9.7)

Hazards: results about named people never leave the restricted repository and never reach the leadership summary.

### Area 11: Azure platform

Where an earlier assessment exists, the first two checks run from its date.

- Activity log export of every write since that date, by resource and person (4.1, 8.2)
- New role assignments and new public endpoints compared with the earlier list (5.4, 6.8, 12.2)
- Confirm the subscription and management group list (1.1)
- Defender for Cloud plan coverage (10.1)
- Who can run code on virtual machines through platform features (5.4; T1651)
- Azure SQL firewall breadth and private endpoints (3.3, 12.2)
- Automation accounts and managed identities with wide rights (5.5; T1078.004)
- Key Vault network access and data roles (3.3)
- CIS Azure Foundations: the Defender for Cloud compliance view where a CIS standard is already assigned; controls added since are checked by script against the current version
- Secret scanner over infrastructure repositories and app settings; names only (T1552.001)

### Area 12: Endpoints

- Three-way inventory: device management, endpoint protection and the network client list; devices in none or only one (1.1, 1.2)
- Stale device objects counted as compliant (T1078.004); devices past end of support (2.2)
- Attack surface reduction mode and hit report; tamper, cloud and network protection per device (10.1, 10.5, 10.7)
- Disk encryption key escrow; local administrator password coverage; users who are local administrators (3.6, 4.7, 5.4)
- CIS-CAT Lite on a sample of physical Windows 11 devices and one virtual desktop host, where virtual desktops are used (CIS Windows 11 Enterprise 5.1.1)
- Vulnerability exposure change since the previous baseline, internet-facing software first (7.3, 7.4)
- Patch speed: days from release to installed for Windows, third-party applications and firmware; where virtual desktops are used, how often golden images are rebuilt (7.3, 7.4)
- Browsers: extension control and saved passwords (9.1, 9.4; T1176, T1555.003)
- Workstation-to-workstation traffic: host firewall rules between user devices (4.5, 13.4; T1021)
- Where virtual desktops are used, the golden image and profile share permissions: baked-in credentials, stale software and who can read profiles (4.1, 3.3)
- Any host where coding agents run, if one exists: who signs in, cached tokens and credentials (names and paths only), patches, backup (12.8; T1552.001, T1528)
- Android and iOS: patch compliance, enrolment type, lost-device handling (4.11)
- Special-purpose and unmanaged devices: credentials (asked, not tried), services, patch route, segment (4.7, 12.2)

### Area 14: Physical and site walk-through (per site; yes, no or photo)

Reference: NIST 800-53 physical protection family and Payment Card Industry requirement 9 (CIS Controls have no physical safeguards). The checklist is `walk-through/site-checklist.md`.

- Network closet locked and who holds keys; gear out of public reach; battery backup; camera on the closet
- Where card payments are taken: payment terminal serial numbers match inventory; tamper inspection log kept; the walker asks a member of staff how they would spot a swapped terminal
- Live network jacks in public areas; unattended unlocked computers; Wi-Fi passwords on display
- Special-purpose device placement; printer stored-scan settings; telephony equipment secured
- Visitor and vendor sign-in; device disposal; unknown devices plugged in (T1200)

Nothing is unplugged. Closets and labels are photographed, never passwords.

### Area 10: Identity and privileged access

- Maester and the ScubaGear identity checks, compared against any earlier findings and plan (4.1)
- Conditional Access: report-only policies, trusted locations, any legacy sign-in exceptions; exclusions on the settled list are not re-raised (6.3, 6.4)
- Token theft: device code flow and authentication transfer blocked; token protection, continuous access evaluation and sign-in frequency for administrators (6.3, 6.5; T1528, T1539, T1550.001)
- Signs of token replay in the sign-in logs: one session seen from several networks (8.11; T1550.001)
- Reset path: who holds reset roles, self-service reset methods, Temporary Access Pass policy, directory reset rights and password writeback (5.6, 6.2; T1556.006, T1621)
- Emergency access accounts: count, credential strength, cloud-only, and whether a sign-in alerts anyone (5.4, 8.11)
- New consent grants and new credentials on applications; user consent setting and administrator consent workflow (2.1, 6.1; T1098.001, T1528)
- Applications with no owner; expiring credentials; managed identities with directory or role-assignment rights (5.4, 5.5; T1098.003)
- Guests: last sign-in, invite settings, what vendor access groups grant (5.3; T1199)
- Directory synchronisation and service accounts that cross on-premises and cloud; no synced account holds a cloud role (5.4, 5.5; T1556.007, T1558.003)
- Sign-in from unmanaged personal devices: what is allowed, and for which applications (6.3; T1539)
- Friction that can be removed: passkey readiness, and how often users are asked to sign in again (6.3, 6.5)

Hazards: no reset or consent is ever triggered by the review.

### Area 6: Email and collaboration

Baselines
- ScubaGear for Exchange Online, Defender, SharePoint and Teams (CISA Secure Cloud Business Applications baselines)
- Maester with the CIS Microsoft 365 Foundations Exchange, SharePoint and Teams sections

Mail path and impersonation
- Mail authentication lined up with every real sender on every domain; progress on enforcement (9.5; T1566, T1656)
- Inbound connectors, rules that skip filtering, allow lists, and connectors or rules no longer needed (9.7)
- Phishing-simulation delivery settings against filter bypasses (9.7)
- Outside forwarding: tenant policy, mailbox forwarding, inbox rules that forward or delete; action and target only (3.3; T1114.003, T1137.005)
- Mailbox delegation and applications with mail access, and whether that access is scoped (6.8; T1098.002, T1199)
- Sending sign-in per mailbox, shared mailboxes that allow sign-in (6.3; T1078.004)
- Defender for Office 365 coverage: who is in which policy, impersonation protection, attachment scanning for files, quarantine release, where user reports go (9.7)

Sharing
- SharePoint and OneDrive: anonymous links, default link type, expiry, guest expiry, unmanaged-device access (3.3; T1213.002)
- Teams: outside access, anonymous join, third-party apps; help desk impersonation over Teams chat is a known ransomware entry (6.1; T1566.003)
- Power BI publishing and sharing settings (3.3; T1567)

Power Platform (findings go to the builder's extract)
- Environments, who may create them, tenant isolation (4.1)
- Connector policies, especially web requests, custom connectors and database connections; flows owned by service accounts (3.3; T1567, T1078.004)

Copilot
- Oversharing Copilot can reach: broadly shared sites and libraries, by permission metadata only (3.3; OWASP Large Language Model item 2)
- Who can create and publish agents; what is installed; audit records (2.5; OWASP item 6)

Hazards: mail content and subjects are never read; rule keywords are not output; per-mailbox reads are batched.

### Area 7: Data and databases

Benchmarks
- The CIS SQL Server benchmark matching each instance's version, as a fixed script of catalog reads (4.1, 7.3)
- Unsupported database instances, if any: inventory and reachability only (2.2; T1190)
- Azure SQL against the CIS Azure Database Services benchmark and Defender for Cloud: public access, server and database firewall rules, directory-only sign-in, auditing, encryption (12.2, 4.4)

Privilege paths to the business system and the ledger
- Administrator-level logins and service account rights (5.4; T1078.002)
- Linked servers: stored credentials and what they can do on the far side (6.8; T1210)
- Scheduled jobs: owners, proxies, steps that run commands (2.7; T1053, T1505.001)
- Replication: agent accounts, snapshot folder access, the login used at the far end (3.3; T1039)
- Shared database logins (5.2; T1078)

Secrets
- Secret scanner across all repositories with history, and across information technology shares; location only (16.12, 3.11; T1552.001)
- Application settings, connections, automation variables and variable groups: names and whether each is a vault reference, never values (3.11; T1552)
- Key Vaults: expiry, rotation age, unused grants, network access (3.11; T1555.006)

Storage, shares and data map
- Storage accounts: anonymous access, shared keys, network rules, soft delete, immutability; control-plane properties and names only (3.3, 11.3; T1530)
- Shares where everyone can modify: the ransomware reach (3.3; T1486)
- Where database backups land and who can delete them (11.3; T1490)
- Where sensitive data lives: customer data, payroll flows, any card data outside the payment path; schema and column names only (3.2, 3.7)
- Data theft controls: data loss prevention policies in place, alerts on mass download or mass sharing (3.13; T1567)
- How much old data is kept, and whether any can go: less data means less extortion leverage (3.1, 3.4)

Hazards: production reads use catalog views with a short lock timeout, outside business hours; no password-guessing functions; settings output is filtered before display; the secret scanner is throttled and run from one named host so it does not look like ransomware.

### Area 9: Applications and the build and deploy chain

This review does white-box (static) reviews only, using your own application review
procedure. Live tiered tests go on the active-test list. List every application and choose a
depth for each:

| Kind of application | This review | Proposed for the active-test list | Why |
|---|---|---|---|
| Takes input from outside (mail, uploads, public forms) and feeds a business system | Static | Authenticated test on a test copy | Outside content reaches business data |
| Reads or writes business system data directly | Static | Authenticated test on a test copy | Direct path to a target |
| Anonymous and internet-facing | Static | Read-only test | Reachable by anyone |
| Handles staff money or personal data | Static | Authenticated test on a test copy | Personal and financial data |
| Internal tools and knowledge bases | Static | none | Shared access |
| Static sites and directories | Configuration only | none | Low privilege |
| Reporting and script repositories | Secrets and dependencies only | none | Little logic to review; stored credentials are the usual risk |
| Already tested applications | Changes since the last test | none | |

Build and deploy chain
- Azure DevOps organisation policies: token lifetime and scope, outside access, audit stream (6.1, 16.1; T1078.004)
- Branch policies and who can push to deploy branches (16.1; T1195.002)
- Service connections and their Azure roles (5.5; T1098.001)
- Deploys made by hand; publishing credentials on apps (6.8; T1078, T1528)
- Who can write the package an app runs from (16.7; T1195.002, T1525)
- GitHub organisation: shared sign-ins, two-factor, outside collaborators, installed apps, dependency alerts (5.2, 6.5)
- Dependencies: lock files, pinning, advisories, internal-sounding package names someone could register publicly (16.4, 16.5; T1195.001)
- Logic App triggers and Function authorization levels across all apps; built-in sign-in settings (16.10; T1648)
- One named owner per application, and a rule for when an application gets reviewed (16.1, 16.14)
- Whether every pull request gets a security review, and whether dependency updates are automated (16.5, 16.12)

### Area 13: Artificial intelligence tooling

Any host where coding agents run, as a high-value target (if such a host exists)
- What any session on such a host can obtain from the host's own identity, if it has one, and what that identity can read (OWASP item 6; 5.4; T1552.005)
- Allowlists, automatic modes, and what any guard blocks against what it only logs (OWASP item 6; 2.7)
- Permissions on transcripts, sign-in profile folders, environment variables and repository clones; secret scanner hits by location only (3.3; T1552.001)
- Plugins, skills and connectors pulled from outside, and how they are pinned (OWASP item 3; 16.4; T1195)

Prompt injection channels
- Every path where an agent reads tickets, mail, documents, a knowledge base or web pages and can then write or send (OWASP items 1 and 5)
- What any Microsoft 365 connector for an assistant is granted tenant-wide (OWASP item 6; T1114.002)

Other services
- Model sandboxes and hosted model services: sign-in type, network access, content filters, spend caps (OWASP item 10; NIST generative profile)
- Any self-hosted model machine, and anything that relays to one: authentication, address restriction, key storage, patching, local administrators, where models came from (OWASP items 2 and 3; 12.2, 7.3; T1133)
- Unsanctioned artificial intelligence use seen in cloud application discovery (2.3)

Governance
- Activity monitoring of agent sessions: checks ranked by attack path (8.11)
- Controls mapped to the NIST generative profile; MITRE technique identifiers for artificial intelligence confirmed against the published matrix before use

Hazards: transcripts are other users' work, so permissions and scanner hit locations only; no injection test is run in this review.

## Stage 3: attack paths

One file per path in `paths/`:

```
id: PATH-<driver>-<nn>
driver: account takeover | ransomware | flaw exploitation | supply chain
start: <foothold>
target: <one of the targets>
steps:
  - n: 1
    action: <plain sentence>
    technique: T####
    enabled_by: [finding ids]
    barrier: none | weak | strong
    seen: alerted | logged, not alerted | not logged
rating: Critical | High | Medium | Low
breakers: [fix ids, with the step each breaks]
notes: <assumptions to verify>
```

Path rating, first match wins:
1. Low: two or more strong barriers.
2. Medium: exactly one strong barrier.
3. High: no strong barrier, and either more than three steps or at least one step alerted round the clock.
4. Critical: no strong barrier, three or fewer steps, no step alerted round the clock.

Final finding rating: the highest rating of any path it enables. A finding on no path is Low,
or Medium where the benchmark marks it as a core control, never higher.

Provisional rating (given when the area runs, before paths exist): Critical if a
known-exploited flaw or a single step reaches a target from the internet or from any
standard user; otherwise the reviewer's best estimate, marked provisional. Stage 3 replaces it.

Identifiers: findings `F-<area number>-<nnn>`, paths as above, fixes `FIX-<nnn>`.

Stage 3 is done when each seed scenario below, and any other path the findings suggest, is
either written as a path file or struck with the reason.

The fix that breaks the most paths: matrix of fixes against paths; score each fix by the
weight of the paths it breaks (Critical 8, High 4, Medium 2, Low 1); take the top fix, remove
its paths, repeat. That order becomes the roadmap order.

Example seed scenarios for the stage to work through (adapt to your targets and drop any that do not apply):
1. A non-office worker's session stolen through a fake sign-in page → remote desktop or web portal → business system data
2. Vendor or guest account → a server sign-in it should not have → domain control
3. Internet-facing server exploited → production database
4. If a host where coding agents run exists: a compromised coding-agent session on it → its identity, cached tokens and any shared secret store
5. Ransomware with a domain administrator account → backups destroyed → operations stopped
6. Fraudulent payment-change email → ledger bank-detail change
7. Backup product or provider compromised → all mail and files
8. Registrar, network management cloud or payment terminal service account taken over → DNS, site networks or the payment path

## Stage 4: outputs

Finding file: see `FINDING-FORMAT.md`. Beyond the fields there, the final register adds for
each finding: paths it sits on, final rating and reason, effort, user impact and rollout
steps, blast radius tier and the rollback it requires, detection candidate, related active
test, and fix sign-off (both reviewers, with the date).

Roadmap: one table grouped by tier (already licensed / configure with what you own / needs
purchase). Columns: order (from the path matrix), item, finding identifiers, driver, what it
blocks or alerts on, paths broken, effort, user impact, monthly cost, rollback note,
prerequisite, status.

Active-test list. Columns: test, what it proves, prerequisites, proposed window, who signs
off, stop conditions, people told beforehand, evidence to keep.

Leadership summary (one page, after triage): headline in business terms; where you stand per
NIST Cybersecurity Framework 2.0 function; top five risks as business outcomes; what is being
done with what you own; what needs spending and why, with monthly cost; decisions needed from
leadership. No named individuals, no technical identifiers.

Triage: the review team marks every finding fix, accept or settled. No fix is carried out
until both reviewers have signed off on it. The leadership summary is written only after that.

The review is finished when the register, the roadmap, the active-test list and the
leadership summary exist, the verification checks below pass, and the lead reviewer signs off.

## Settled items the review must not re-raise

Maintained in `settled.md`. The review checks each candidate finding against it before
recording.

## To confirm before relying on them

Read at the publishers' own pages in the first Stage 0 session:

- **Benchmark versions.** The current version of every benchmark in the areas table.
- **Baseline tool permissions.** The roles and consents each tool needs today.
- **Tool licences.** Whether each tool's licence allows internal use by your organisation.

## Mitigation and alerting candidates (starting list)

A generic list of controls to test against what each area finds. It says nothing about any
environment. Sort whatever survives into your own roadmap tiers (already licensed / configure
with what you own / needs purchase) from your own licence position. Each survivor becomes a
roadmap row with a rollback plan and a before-state snapshot. Look up current public list
prices yourself and mark them unconfirmed.

- Detection: security alerts that reach a person at any hour; identity, audit, activity, server and network logs in one workspace; query alerts for emergency account sign-in, Conditional Access policy change, credential added to an application, consent grant, role activation outside working hours, device code sign-in and guest sign-in; decoy accounts, files and secrets; weekly match of the known-exploited list against the vulnerability inventory
- Identity: block device code flow; restrict user consent and use the administrator consent workflow; limit guest invites; phishing-resistant sign-in for administrators; passkeys for staff; risk policies and access reviews
- Email and sharing: mail authentication enforcement on every domain; strict preset policy for administrators, executives and finance; block outside auto-forwarding; weekly comparison of inbox forwarding rules; Teams outside access by allow list; "specific people" as the default link, with expiry on anonymous links
- Endpoints and servers: attack surface reduction rules from audit to block; tamper protection everywhere; stale device clean-up; local administrator password management; server protection plans
- Network: flow logs and network security groups on every subnet; outbound filtering
- Backup: vault immutability, soft delete and multi-user authorization; a restore drill schedule
- Data: database auditing to the workspace; public access denied where private endpoints exist; expiry dates on secrets; per-application database logins in place of shared ones
- Applications: dependency alerts and automated updates; two-factor and per-person accounts in source control; token lifetime policy; a secret scan before commit and on a schedule; a security review on every pull request
- Artificial intelligence: per-user consent on any assistant connector; directory-only sign-in on hosted model services; restricted agent creation; per-task identities and tool-call logging where coding agents run
- People and process: caller verification for resets; call-back on payment changes; incident plan with a printed contact list; quarterly guest and vendor access review
- Physical: closet locks, payment terminal tamper log, unused public network jacks disabled

## Active tests to schedule (starting list)

Not run in this review. Each area adds to or strikes from this list; the final list uses the
columns in Stage 4.

| Test | What it proves | Sign-off |
|---|---|---|
| Fire one security alert late at night | Someone is actually woken | Lead reviewer |
| Emergency account sign-in drill | The alert fires and reaches a person | Lead reviewer |
| Restore drills: one server, the business system to an isolated server, one mailbox | Recovery works, and how long it takes | Lead reviewer and database owner |
| Ransomware tabletop exercise | The incident plan holds without Microsoft 365 | Leadership |
| Phishing exercise, including a device code and a consent lure against test users | Filtering, reporting and sign-in controls | Lead reviewer |
| Help desk impersonation call for a test administrator's reset | Caller verification is followed | Management |
| Teams message from an outside tenant posing as the help desk | Outside access controls | Management, human resources told |
| Spoofed mail claiming each of your domains, to a test mailbox | Mail authentication and connectors | Lead reviewer |
| Token replay of a test user's session from another network | Session controls | Lead reviewer |
| Guest Wi-Fi and site segment reachability test | Segmentation holds | Both reviewers |
| Authorised password audit | Weak and reused passwords | Lead reviewer and database owner |
| Active Directory attack-path mapping | Paths the read-only analysis cannot see | Lead reviewer (tool approval needed) |
| Write-access sweep of shares as a test standard user | Ransomware reach | Lead reviewer |
| Linked-server hop from a low-privilege test login | What the stored credential can really do | Database owner, maintenance window |
| Card number pattern scan on a restored copy | No card data outside the payment path | Lead reviewer and finance |
| Anonymous link opened from an unmanaged device | Sharing and device policies | Lead reviewer |
| Assistant oversharing probe with a test user | What the assistant exposes | Lead reviewer and human resources |
| Connector policy test in a sandbox environment | Low-code platform policy holds | Application builder and lead reviewer |
| Tiered application tests listed under area 9 | Each application under live attack | Per your application review procedure |
| If a coding-agent host exists: token request for its identity from a test standard session | What any session holder obtains | Lead reviewer |
| Harmless planted instruction in a test ticket, mailbox and document | Whether an agent obeys embedded instructions | Lead reviewer, all users of that host told |
| Outside penetration test by an independent firm | An independent view of the whole | Leadership |

## Verification (how you know the review itself was done properly)

- **Coverage.** Every check in an area's list ends as one of: finding, clean with evidence, or could not be read with the reason. An area is not closed with a blank.
- **Evidence.** Every finding names the read that produced it, so a second person can repeat it. A finding that cannot be reproduced is marked as a hypothesis.
- **Nothing changed.** After each area, the Azure Activity log and the identity audit log are read for the identity that ran it over the session window and must show no writes other than the expected ones: that person's own role activations, the consent grant and removal for the baseline tools, and the foundation steps. The network management credential is read-only; the refusal test result is kept.
- **No secrets stored.** The secret scanner runs over the restricted repository before every commit.
- **Settled list respected.** Each status roll-up states that new findings were checked against it.
- **Builder's extract.** Checked against the owner map: it holds every finding on the builder's work and nothing else.
- **Roadmap order.** Re-running the path matrix from the path files gives the same order.
- **Status page.** Rebuilding it from the finding files gives the same table.
- **Leadership summary.** Every statement traces to a finding identifier in a working copy kept in the restricted repository.

## Guardrails for whoever runs a session

- Pull the repository first and read `status.md` and `settled.md` before starting.
- Read-only. If a check cannot be done without a change or without more access, record it as could not be read and stop there.
- Never expose, log or commit secrets, connection strings or personal data. Write where a secret is, never what it is.
- Anything touching production, and anything destructive or hard to reverse, is confirmed with the lead reviewer first.
- If reality differs from the plan (missing input, different layout, failed assumption), stop and report. Do not improvise a workaround.
- On finishing a session: update `areas.json`, `notes.json` and `status.md`, rebuild the pages, and report what was done with evidence.
