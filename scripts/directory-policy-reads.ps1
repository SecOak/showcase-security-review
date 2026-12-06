<#
.SYNOPSIS
Area 2, directory half: policy links, logon rights, service state, event counts and the effective audit policy.

.DESCRIPTION
Read-only. Get-AD*, policy files on the SYSVOL share, service state and event counts over RPC,
and one remote auditpol read on one domain controller. Nothing is set, added or removed. No secret value is printed or stored.
Only one controller is opened with a remote PowerShell session: the PDC emulator, or the one named with
-AuditPolicyController. Choose one where a remote session is known to be safe.

Rights needed. The directory and SYSVOL reads run from a standard domain account on a domain-joined
Windows machine with the Active Directory module. The reads on the domain controller (the remote
session, the Security log counts, service state and auditpol) need an administrator account there.
An account that already holds Event Log Readers and Remote Management Users can open the session
and count events, but cannot read the audit policy. Whatever cannot be read prints a message and the
script carries on. Do not grant a role only to make these reads work. Tell whoever watches your
alerts before you run it. Run by hand from the review workstation; nothing else calls it.

.PARAMETER PolicyNames
Display names of policies to trace (where each is linked and who it applies to). Optional.

.PARAMETER AuditPolicyController
Host name of the one domain controller that gets the remote audit policy read. Defaults to the PDC emulator.
#>
param([string[]]$PolicyNames = @(), [string]$AuditPolicyController)
Import-Module ActiveDirectory
$ErrorActionPreference = 'Continue'
function Head($t) {
    <#
    .SYNOPSIS
    Prints a section title so the text output can be read in parts.
    .PARAMETER t
    The title to show between two lines of equals signs.
    #>
    "`n=== $t ==="
}
# Section: the domain, its name and the policy share path that every read below uses.
$dom = Get-ADDomain; $dn = $dom.DistinguishedName; $dns = $dom.DNSRoot
$polRoot = "\\$dns\SYSVOL\$dns\Policies"

# Section: read every policy object and every policy link (domain, organizational units and sites), so later sections can look links up by identifier.
$gpo = @{}
Get-ADObject -SearchBase "CN=Policies,CN=System,$dn" -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName, flags |
  ForEach-Object { $gpo[$_.Name.ToUpper()] = [pscustomobject]@{ Guid = $_.Name.ToUpper(); Name = $_.displayName; Flags = $_.flags } }
$flagText = @{ 0 = 'enabled'; 1 = 'user half disabled'; 2 = 'computer half disabled'; 3 = 'all settings disabled' }
$links = foreach ($o in @(Get-ADObject -LDAPFilter '(gPLink=*)' -SearchBase $dn -Properties gPLink, gPOptions) +
                         @(Get-ADObject -LDAPFilter '(gPLink=*)' -SearchBase "CN=Sites,$((Get-ADRootDSE).configurationNamingContext)" -Properties gPLink, gPOptions)) {
    foreach ($m in [regex]::Matches([string]$o.gPLink, '\[LDAP://cn=(\{[^}]+\}),[^;]+;(\d+)\]', 'IgnoreCase')) {
        $opt = [int]$m.Groups[2].Value
        [pscustomobject]@{ Container = $o.DistinguishedName; Guid = $m.Groups[1].Value.ToUpper(); LinkDisabled = [bool]($opt -band 1); Enforced = [bool]($opt -band 2); BlockInheritance = ($o.gPOptions -eq 1) }
    }
}
# Section: totals for policy objects and links, and containers that block inheritance.
Head 'Policy objects and links: totals'
"policy objects: $($gpo.Count); links: $(@($links).Count); policies with no link at all: $(@($gpo.Keys | Where-Object { $_ -notin $links.Guid }).Count)"
"containers that block inheritance: $(@($links | Where-Object BlockInheritance | Select-Object -ExpandProperty Container -Unique) -join ' | ')"

function Short($c) {
    <#
    .SYNOPSIS
    Shortens a distinguished name by removing the domain suffix, so output lines stay readable.
    .PARAMETER c
    A distinguished name inside the domain.
    .OUTPUTS
    The name without the domain part, or '(domain root)' when nothing is left.
    #>
    ($c -replace ",$([regex]::Escape($dn))$", '') -replace '^$', '(domain root)'
}
function ComputersUnder($c) {
    <#
    .SYNOPSIS
    Counts the enabled computers under a container and how many have signed in recently.
    .PARAMETER c
    Distinguished name of the container (organizational unit or domain root) to count under.
    .OUTPUTS
    One summary line: enabled computers, those seen in the last 45 days, and how many of those are servers.
    #>
    $all = @(Get-ADComputer -SearchBase $c -Filter 'Enabled -eq $true' -Properties OperatingSystem, LastLogonDate)
    $live = @($all | Where-Object { $_.LastLogonDate -gt (Get-Date).AddDays(-45) })
    "{0} enabled computers, {1} signed in within 45 days ({2} servers)" -f $all.Count, $live.Count, @($live | Where-Object OperatingSystem -like '*Server*').Count
}

# Section: trace each requested policy to its links and to the groups it applies to.
Head 'Named policies: where each is linked and who it applies to'
foreach ($n in $PolicyNames) {
    $g = $gpo.Values | Where-Object Name -eq $n
    if (-not $g) { "$n : no policy object with this exact name"; continue }
    "$n  [$($flagText[[int]$g.Flags])]"
    $l = @($links | Where-Object Guid -eq $g.Guid)
    if (-not $l) { '    not linked anywhere' }
    foreach ($x in $l) { "    linked to {0}{1}{2}: {3}" -f (Short $x.Container), $(if ($x.LinkDisabled) { ' (LINK DISABLED)' }), $(if ($x.Enforced) { ' (enforced)' }), (ComputersUnder $x.Container) }
    # security filtering: who has Apply Group Policy
    $acl = Get-Acl "AD:CN=$($g.Guid),CN=Policies,CN=System,$dn"
    $apply = $acl.Access | Where-Object { $_.ObjectType -eq 'edacfd8f-ffb3-11d1-b41d-00a0c968f939' -and $_.AccessControlType -eq 'Allow' } | ForEach-Object { $_.IdentityReference.Value }
    "    applies to: $(@($apply | Sort-Object -Unique) -join ', ')"
}

# Section: for each container holding servers, list the policies that reach it, so reviewers know what governs servers.
Head 'Where the server computer objects sit, and the policies linked there'
$servers = Get-ADComputer -Filter 'Enabled -eq $true -and OperatingSystem -like "*Server*"' -Properties OperatingSystem, LastLogonDate
$servers | Group-Object { $_.DistinguishedName -replace '^CN=[^,]+,', '' } | Sort-Object Count -Descending | ForEach-Object {
    $c = $_.Name
    "{0}: {1} servers ({2})" -f (Short $c), $_.Count, (($_.Group.Name | Sort-Object) -join ', ')
    $chain = @(); $p = $c
    while ($p) { $chain += $p; if ($p -eq $dn) { break }; $p = $p -replace '^[^,]+,', '' }
    foreach ($k in $chain) {
        foreach ($x in @($links | Where-Object Container -eq $k)) {
            "    {0}{1}{2}  <- {3}" -f $gpo[$x.Guid].Name, $(if ($x.LinkDisabled) { ' (link disabled)' }), $(if ($x.Enforced) { ' (enforced)' }), (Short $k)
        }
    }
}

# Helper for the logon rights section below: turns a security identifier in a policy rights line into an account name.
function Resolve-Entry($e) {
    <#
    .SYNOPSIS
    Turns one entry of a policy rights line into an account name where it is a security identifier.
    .PARAMETER e
    One comma-separated entry from a policy security file, either a name or a star-prefixed identifier.
    .OUTPUTS
    The account name, the original text when it was already a name, or the identifier marked 'does not resolve'.
    #>
    $e = $e.Trim()
    if ($e -notmatch '^\*S-') { return $e }
    $sid = $e.TrimStart('*')
    try { ([System.Security.Principal.SecurityIdentifier]$sid).Translate([System.Security.Principal.NTAccount]).Value } catch { "$sid (does not resolve)" }
}
# Section: logon and backup rights set by the policies linked to the Domain Controllers container, resolved to names so reviewers can see who holds them.
Head 'Logon and backup rights set by the policies linked to the Domain Controllers container'
$dcOu = "OU=Domain Controllers,$dn"
$rights = 'SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight', 'SeDenyInteractiveLogonRight', 'SeDenyRemoteInteractiveLogonRight', 'SeDenyNetworkLogonRight', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeDebugPrivilege', 'SeEnableDelegationPrivilege', 'SeSyncAgentPrivilege'
foreach ($x in @($links | Where-Object Container -eq $dcOu)) {
    $inf = Join-Path $polRoot "$($x.Guid)\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    "policy: $($gpo[$x.Guid].Name)$(if ($x.LinkDisabled) { ' (link disabled)' })"
    if (-not (Test-Path $inf)) { '    no security settings file'; continue }
    $text = Get-Content $inf
    foreach ($r in $rights) {
        $line = $text | Where-Object { $_ -match "^$r\s*=" } | Select-Object -First 1
        if ($line) { "    {0}: {1}" -f $r, ((($line -split '=', 2)[1] -split ',' | ForEach-Object { Resolve-Entry $_ }) -join '; ') }
        else { "    ${r}: not set in this policy (Windows default applies)" }
    }
    $lm = $text | Where-Object { $_ -match 'LmCompatibilityLevel|LDAPServerIntegrity|LdapEnforceChannelBinding|RequireSignOrSeal|SCENoApplyLegacyAuditPolicy' }
    "    related security options: $(if ($lm) { $lm -join ' | ' } else { 'none set' })"
    $csv = Join-Path $polRoot "$($x.Guid)\MACHINE\Microsoft\Windows NT\Audit\audit.csv"
    "    advanced audit file present: $(Test-Path $csv)"
}
# Section: members of groups that allow sign-in or control on a domain controller.
Head 'Groups that grant sign-in or control on a domain controller: members (recursive, enabled state)'
foreach ($g in 'Administrators', 'Remote Desktop Users', 'Server Operators', 'Backup Operators', 'Print Operators', 'Account Operators', 'ADSyncAdmins', 'ADSyncOperators', 'ADSyncBrowse', 'ADSyncPasswordSet') {
    try {
        $m = @(Get-ADGroupMember $g -Recursive -ErrorAction Stop | Where-Object objectClass -eq 'user' | Get-ADUser -Properties Enabled, LastLogonDate)
        "{0}: {1} user accounts, {2} enabled: {3}" -f $g, $m.Count, @($m | Where-Object Enabled).Count, ((@($m | Where-Object Enabled).SamAccountName | Sort-Object) -join ', ')
    } catch { "${g}: group not present" }
}

# Section: service state on each domain controller, read over RPC so that no remote session is opened for it.
$dcs = (Get-ADDomainController -Filter *).HostName | Sort-Object
Head 'Services on each controller (service control manager over RPC; no remote session)'
foreach ($d in $dcs) {
    foreach ($s in 'Spooler', 'AATPSensor', 'Sense', 'ADSync', 'WinRM') {
        $q = (sc.exe "\\$d" query $s 2>&1 | Out-String); $c = (sc.exe "\\$d" qc $s 2>&1 | Out-String)
        $state = if ($q -match 'STATE\s*:\s*\d+\s+(\w+)') { $Matches[1] } elseif ($q -match '1060') { 'not installed' } else { 'unreadable: ' + ($q.Trim() -split "`n")[0] }
        $start = if ($c -match 'START_TYPE\s*:\s*\d+\s+(\w+)') { $Matches[1] } else { '' }
        "{0,-22} {1,-11} {2,-14} {3}" -f $d, $s, $state, $start
    }
}

# Section: counts of key Security event numbers per controller over the last hour, to show which audit categories really write events (a policy can look right and still log nothing).
Head 'Security events actually written in the last 60 minutes (event log over RPC; first 5000 newest)'
$ids = [ordered]@{ 4624 = 'sign-in success'; 4625 = 'sign-in failure'; 4768 = 'Kerberos ticket request'; 4769 = 'Kerberos service ticket'; 4776 = 'NTLM validation'; 4672 = 'special privileges at sign-in'; 4673 = 'privileged service called'; 4688 = 'process created'; 4662 = 'directory object operation'; 5136 = 'directory object changed'; 4719 = 'audit policy changed'; 4739 = 'domain policy changed'; 4720 = 'user created'; 4728 = 'member added to global group'; 4738 = 'user changed' }
foreach ($d in $dcs) {
    try {
        $ev = @(Get-WinEvent -ComputerName $d -FilterHashtable @{ LogName = 'Security'; StartTime = (Get-Date).AddMinutes(-60) } -MaxEvents 5000 -ErrorAction Stop)
        $by = $ev | Group-Object Id -AsHashTable
        "$d : $($ev.Count) events read, oldest $($ev[-1].TimeCreated.ToString('HH:mm:ss'))"
        foreach ($k in $ids.Keys) { "    {0} {1,-32} {2}" -f $k, $ids[$k], $(if ($by -and $by[$k]) { $by[$k].Count } else { 0 }) }
        "    other event numbers seen: $(@($ev.Id | Sort-Object -Unique | Where-Object { $_ -notin $ids.Keys }) -join ', ')"
    } catch { "$d : event log not readable this way: $($_.Exception.Message)" }
}

# Section: effective audit policy and related registry settings on one controller, read in a single remote session; this is the only remote session the script opens.
$auditController = if ($AuditPolicyController) { $AuditPolicyController } else { $dom.PDCEmulator }
Head "Effective audit policy on $auditController (auditpol, remote session)"
try {
    # Collect everything in one remote call so one session carries all the reads.
    $r = Invoke-Command -ComputerName $auditController -ErrorAction Stop -ScriptBlock {
        $csv = auditpol /get /category:* /r | ConvertFrom-Csv
        $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
        $sb  = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
        $ml  = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging' -ErrorAction SilentlyContinue
        $tr  = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' -ErrorAction SilentlyContinue
        $nt  = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
        $sec = Get-WinEvent -ListLog Security
        [pscustomobject]@{
            Audit = $csv | Select-Object Subcategory, 'Inclusion Setting'
            ForceSubcategory = $lsa.SCENoApplyLegacyAuditPolicy; LmLevel = $lsa.LmCompatibilityLevel
            ScriptBlock = $sb.EnableScriptBlockLogging; ModuleLog = $ml.EnableModuleLogging; Transcription = $tr.EnableTranscripting
            LdapSigning = $nt.LDAPServerIntegrity; ChannelBinding = $nt.LdapEnforceChannelBinding
            SecurityLogMaxMB = [int]($sec.MaximumSizeInBytes / 1MB); SecurityLogMode = $sec.LogMode
            Spooler = (Get-Service Spooler).Status; SpoolerStart = (Get-Service Spooler).StartType
        }
    }
    # Print the audit subcategories that are on, then the counts and the related settings.
    $r.Audit | Where-Object 'Inclusion Setting' -ne 'No Auditing' | ForEach-Object { "    {0,-45} {1}" -f $_.Subcategory, $_.'Inclusion Setting' }
    "    subcategories set to No Auditing: $(@($r.Audit | Where-Object 'Inclusion Setting' -eq 'No Auditing').Count) of $(@($r.Audit).Count)"
    "    of note, No Auditing: $((@($r.Audit | Where-Object { $_.'Inclusion Setting' -eq 'No Auditing' -and $_.Subcategory -match 'Logon$|Directory Service Changes|Directory Service Access|Audit Policy Change|Authentication Policy Change|Sensitive Privilege Use|Security Group Management|Kerberos|Process Creation|Security System Extension' }).Subcategory) -join '; ')"
    "    force subcategory settings (SCENoApplyLegacyAuditPolicy): $(if ($null -eq $r.ForceSubcategory) { 'not set' } else { $r.ForceSubcategory })"
    "    LAN Manager level: $(if ($null -eq $r.LmLevel) { 'not set (default)' } else { $r.LmLevel }); directory signing (LDAPServerIntegrity): $(if ($null -eq $r.LdapSigning) { 'not set' } else { $r.LdapSigning }); channel binding: $(if ($null -eq $r.ChannelBinding) { 'not set' } else { $r.ChannelBinding })"
    "    PowerShell script block logging: $([bool]$r.ScriptBlock); module logging: $([bool]$r.ModuleLog); transcription: $([bool]$r.Transcription)"
    "    Security log: $($r.SecurityLogMaxMB) MB, mode $($r.SecurityLogMode)"
    "    Print Spooler: $($r.Spooler), start type $($r.SpoolerStart)"
} catch { "remote read failed: $($_.Exception.Message)" }
