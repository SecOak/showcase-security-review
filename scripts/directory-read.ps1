<#
.SYNOPSIS
Area 2, directory half: directory-wide and tiering reads.

.DESCRIPTION
Read-only. Get-AD*, access control list reads and a pattern search of SYSVOL files that prints locations and counts only; no secret value is printed or stored.
Nothing is set, added or removed.
Works from a standard domain account on a domain-joined machine that has the Active Directory
module. It needs no rights on the domain controllers beyond ordinary directory read access and
read access to the SYSVOL share. The companion script directory-policy-reads.ps1 needs more.
Output: short account names, counts and dates, printed as text.
A standard account usually cannot read fine-grained password policies, so a count of 0 there means could not be read, not none.
Run by hand from the review workstation; nothing else calls it.
#>
Import-Module ActiveDirectory
$ErrorActionPreference = 'Continue'
$now = Get-Date
function Age($d) {
    <#
    .SYNOPSIS
    Whole days between a date and the time the script started.
    .PARAMETER d
    A date and time, or nothing. Used for password and sign-in dates.
    .OUTPUTS
    An integer number of days, or $null when no date was given (never set, never signed in).
    #>
    if ($d) { [int]($now - $d).TotalDays } else { $null }
}
function Head($t) {
    <#
    .SYNOPSIS
    Prints a section title so the text output can be read in parts.
    .PARAMETER t
    The title to show between two lines of equals signs.
    #>
    "`n=== $t ==="
}

# Section: domain, forest, controllers and recovery settings, the frame for everything below.
$dom = Get-ADDomain; $for = Get-ADForest; $dn = $dom.DistinguishedName
Head 'Domain and forest'
"domain $($dom.DNSRoot)  domain mode $($dom.DomainMode)  forest mode $($for.ForestMode)  domains in forest: $($for.Domains -join ', ')"
"operations masters: PDC $($dom.PDCEmulator); RID $($dom.RIDMaster); infrastructure $($dom.InfrastructureMaster); schema $($for.SchemaMaster); naming $($for.DomainNamingMaster)"
Get-ADDomainController -Filter * | Select-Object Name, OperatingSystem, Site, IsGlobalCatalog, IsReadOnly | Format-Table -AutoSize | Out-String -Width 200
"machine account quota: $((Get-ADObject $dn -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota')"
$rb = Get-ADOptionalFeature -Filter "name -like 'Recycle Bin*'"; "recycle bin enabled scopes: $($rb.EnabledScopes.Count)"
"tombstone lifetime: $((Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$($for.PartitionsContainer -replace '^CN=Partitions,','')" -Properties tombstoneLifetime).tombstoneLifetime)"

# Section: the default and fine-grained password policies. A standard account usually cannot read the fine-grained ones, so a count of 0 can mean could not be read.
Head 'Password policy'
Get-ADDefaultDomainPasswordPolicy | Select-Object MinPasswordLength, PasswordHistoryCount, MaxPasswordAge, LockoutThreshold, LockoutDuration, ComplexityEnabled, ReversibleEncryptionEnabled | Format-List | Out-String
"fine-grained policies: $(@(Get-ADFineGrainedPasswordPolicy -Filter *).Count)"

# Section: password age of the accounts that, if stale, give long-lived control (ticket granting, single sign-on, synchronization).
Head 'Key account password ages (days)'
foreach ($n in 'krbtgt', 'AZUREADSSOACC$') {
  $o = Get-ADObject -LDAPFilter "(sAMAccountName=$n)" -Properties pwdLastSet
  if ($o) { "{0}: {1}" -f $n, (Age ([datetime]::FromFileTime($o.pwdLastSet))) } else { "$n`: not present" }
}
Get-ADUser -LDAPFilter '(|(sAMAccountName=MSOL_*)(sAMAccountName=AAD_*)(sAMAccountName=ADSync*))' -Properties PasswordLastSet, LastLogonDate, Enabled, Description |
  ForEach-Object { "sync account {0}: enabled {1}, password age {2}, last logon {3} days ago" -f $_.SamAccountName, $_.Enabled, (Age $_.PasswordLastSet), (Age $_.LastLogonDate) }

# Section: members of the privileged groups, counted and flagged, with the names listed for the most powerful groups.
$privNames = 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Cert Publishers', 'Key Admins', 'Enterprise Key Admins'
$privMembers = @{}
Head 'Privileged groups (recursive user members)'
foreach ($g in $privNames) {
  try {
    $m = @(Get-ADGroupMember $g -Recursive -ErrorAction Stop | Where-Object objectClass -eq 'user' | ForEach-Object { Get-ADUser $_ -Properties Enabled, PasswordLastSet, LastLogonDate, PasswordNeverExpires, ServicePrincipalName })
    foreach ($u in $m) { $privMembers[$u.SamAccountName] = $true }
    "{0}: {1} users ({2} disabled, {3} password never expires, {4} no logon in 90 days, {5} with a service principal name, oldest password {6} days)" -f $g, $m.Count,
      @($m | Where-Object { -not $_.Enabled }).Count, @($m | Where-Object PasswordNeverExpires).Count,
      @($m | Where-Object { $_.Enabled -and (-not $_.LastLogonDate -or (Age $_.LastLogonDate) -gt 90) }).Count,
      @($m | Where-Object { $_.ServicePrincipalName }).Count, (($m | ForEach-Object { Age $_.PasswordLastSet } | Measure-Object -Maximum).Maximum)
    if ($g -in 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins') { "   members: $(($m | ForEach-Object { $_.SamAccountName + $(if(-not $_.Enabled){' (disabled)'}) }) -join ', ')" }
  } catch { "$g`: not read ($($_.Exception.Message))" }
}
"Protected Users group: $(@(Get-ADGroupMember 'Protected Users').Count) members"
$ac = @(Get-ADUser -LDAPFilter '(adminCount=1)' -Properties Enabled)
"adminCount=1 users: $($ac.Count); of those not in any group above: $(@($ac | Where-Object { -not $privMembers[$_.SamAccountName] }).Count)"

# Section: user accounts with a service principal name, which can be attacked offline.
Head 'Service accounts open to ticket cracking (user objects with a service principal name)'
$spn = @(Get-ADUser -LDAPFilter '(&(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))' -Properties Enabled, PasswordLastSet, LastLogonDate, 'msDS-SupportedEncryptionTypes', adminCount, PasswordNeverExpires)
"count $($spn.Count), enabled $(@($spn | Where-Object Enabled).Count)"
$spn | Where-Object Enabled | Sort-Object PasswordLastSet | Select-Object SamAccountName, @{n = 'pwdAgeDays'; e = { Age $_.PasswordLastSet } }, @{n = 'lastLogonDays'; e = { Age $_.LastLogonDate } },
  @{n = 'encTypes'; e = { $_.'msDS-SupportedEncryptionTypes' } }, @{n = 'privileged'; e = { [bool]$privMembers[$_.SamAccountName] } }, adminCount, PasswordNeverExpires | Format-Table -AutoSize | Out-String -Width 200

# Section: enabled users with weak account flags, counts only except where the list is short.
Head 'No pre-authentication, weak flags'
$u = Get-ADUser -Filter 'Enabled -eq $true' -Properties DoesNotRequirePreAuth, PasswordNotRequired, PasswordNeverExpires, AllowReversiblePasswordEncryption, UseDESKeyOnly, LastLogonDate, PasswordLastSet, Description
"enabled users: $(@($u).Count)"
"no pre-authentication required: $(($u | Where-Object DoesNotRequirePreAuth | ForEach-Object SamAccountName) -join ', ')"
"password not required flag: $(@($u | Where-Object PasswordNotRequired).Count)  [$((($u | Where-Object PasswordNotRequired | Select-Object -First 15).SamAccountName) -join ', ')]"
"password never expires: $(@($u | Where-Object PasswordNeverExpires).Count)"
"reversible encryption: $(@($u | Where-Object AllowReversiblePasswordEncryption).Count);  DES only: $(@($u | Where-Object UseDESKeyOnly).Count)"
"no logon in 180 days or never: $(@($u | Where-Object { -not $_.LastLogonDate -or (Age $_.LastLogonDate) -gt 180 }).Count)"
"password older than 3 years: $(@($u | Where-Object { $_.PasswordLastSet -and (Age $_.PasswordLastSet) -gt 1095 }).Count)"
"description mentions a password (count only, text not shown): $(@($u | Where-Object { $_.Description -match 'pass|pwd|pw[:= ]' }).Count)"

# Section: accounts and computers allowed to act on behalf of other identities.
Head 'Delegation'
$dcNames = (Get-ADDomainController -Filter *).Name
"unconstrained, computers that are not domain controllers: $((Get-ADComputer -Filter 'TrustedForDelegation -eq $true' | Where-Object { $_.Name -notin $dcNames } | ForEach-Object Name) -join ', ')"
"unconstrained, users: $((Get-ADUser -Filter 'TrustedForDelegation -eq $true' | ForEach-Object SamAccountName) -join ', ')"
Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties 'msDS-AllowedToDelegateTo', sAMAccountName, userAccountControl | ForEach-Object { "constrained: {0} -> {1} target(s){2}" -f $_.sAMAccountName, @($_.'msDS-AllowedToDelegateTo').Count, $(if ($_.userAccountControl -band 0x1000000) { ' (any protocol)' }) }
"resource-based delegation set on: $((Get-ADObject -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties sAMAccountName | ForEach-Object sAMAccountName) -join ', ')"

# Section: who holds replication or full-control rights over the domain root and the protected-object template.
Head 'Replication rights and protected-object permissions'
$defaults = 'Domain Controllers|Enterprise Domain Controllers|ENTERPRISE DOMAIN CONTROLLERS|Administrators|Domain Admins|Enterprise Admins|SYSTEM|Enterprise Read-only Domain Controllers|Read-only Domain Controllers'
$repl = @{ '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'get changes'; '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'get changes all'; '89e95b76-444d-4c62-991a-0facbeda640c' = 'get changes filtered' }
$acl = (Get-Acl "AD:$dn").Access
$acl | Where-Object { $_.AccessControlType -eq 'Allow' -and $repl.ContainsKey("$($_.ObjectType)") -and "$($_.IdentityReference)" -notmatch $defaults } | ForEach-Object { "replication right '{0}': {1}" -f $repl["$($_.ObjectType)"], $_.IdentityReference }
$acl | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.ActiveDirectoryRights)" -match 'GenericAll|WriteDacl|WriteOwner' -and "$($_.IdentityReference)" -notmatch $defaults } | ForEach-Object { "domain root control: {0} ({1})" -f $_.IdentityReference, $_.ActiveDirectoryRights }
(Get-Acl "AD:CN=AdminSDHolder,CN=System,$dn").Access | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.ActiveDirectoryRights)" -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|WriteProperty' -and "$($_.IdentityReference)" -notmatch "$defaults|SELF|Cert Publishers|Windows Authorization|Terminal Server License|Pre-Windows 2000|Everyone|Authenticated Users|Key Admins" } |
  ForEach-Object { "AdminSDHolder write: {0} ({1})" -f $_.IdentityReference, $_.ActiveDirectoryRights } | Sort-Object -Unique

# Section: certificate authorities, the trusted certificate store entry count and domain trusts.
Head 'Certificate services and trusts'
$cfg = $for.PartitionsContainer -replace '^CN=Partitions,', ''
$ca = @(Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Filter 'objectClass -eq "pKIEnrollmentService"' -Properties dNSHostName, certificateTemplates)
"enterprise certificate authorities: $($ca.Count)"; $ca | ForEach-Object { "   {0} on {1}, {2} templates published" -f $_.Name, $_.dNSHostName, @($_.certificateTemplates).Count }
"entries in the NTAuth store: $(@((Get-ADObject "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$cfg" -Properties cACertificate).cACertificate).Count)"
$tr = @(Get-ADTrust -Filter *); "trusts: $($tr.Count)"; $tr | ForEach-Object { "   {0}: direction {1}, type {2}, forest transitive {3}, SID filtering quarantined {4}" -f $_.Name, $_.Direction, $_.TrustType, $_.ForestTransitive, $_.SIDFilteringQuarantined }

# Section: who can edit policies linked to the domain controllers, and stored passwords in policy and logon script files (file locations only).
Head 'Group Policy on domain controllers and stored passwords'
$dcOu = "OU=Domain Controllers,$dn"
$links = [regex]::Matches((Get-ADObject $dcOu -Properties gPLink).gPLink + (Get-ADObject $dn -Properties gPLink).gPLink, '\{[0-9A-Fa-f-]{36}\}') | ForEach-Object Value | Sort-Object -Unique
foreach ($id in $links) {
  $gpo = Get-ADObject "CN=$id,CN=Policies,CN=System,$dn" -Properties displayName
  $w = (Get-Acl "AD:$($gpo.DistinguishedName)").Access | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.ActiveDirectoryRights)" -match 'GenericAll|GenericWrite|WriteProperty|WriteDacl|WriteOwner' -and "$($_.IdentityReference)" -notmatch 'Domain Admins|Enterprise Admins|SYSTEM|CREATOR OWNER|ENTERPRISE DOMAIN CONTROLLERS' } | ForEach-Object { "$($_.IdentityReference)" } | Sort-Object -Unique
  "policy '{0}' (linked at domain or domain controllers): other editors: {1}" -f $gpo.displayName, $(if ($w) { $w -join ', ' } else { 'none' })
}
"all policies: $(@(Get-ADObject -SearchBase "CN=Policies,CN=System,$dn" -Filter 'objectClass -eq "groupPolicyContainer"').Count)"
$hits = Get-ChildItem "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies" -Recurse -Include *.xml -ErrorAction SilentlyContinue | Select-String -Pattern 'cpassword="[^"]' -List
"policy files holding a stored password (file location only): $(@($hits).Count)"; $hits | ForEach-Object { "   $($_.Path -replace '^.*\\Policies\\','')" }
$scr = @(Get-ChildItem "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\scripts" -Recurse -File -ErrorAction SilentlyContinue)
"files in the logon scripts share: $($scr.Count); mentioning a password (count only): $(@($scr | Where-Object Length -lt 1MB | Select-String -Pattern 'password\s*=|/user:|net use .* /u' -List).Count)"
