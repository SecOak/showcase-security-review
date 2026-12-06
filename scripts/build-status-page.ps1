<#
.SYNOPSIS
Builds master-status.html: the status page for the review team.

.DESCRIPTION
Reads areas.json, notes.json, the Stage 0 table in status.md and the front matter of the finding files, embeds them in the page template and
writes the page to the repository root. Run it after any change to those sources, then refresh the page. It takes no parameters and changes only its output file.

.OUTPUTS
One line naming the page built, its size, and how many findings, steps and areas it holds.
#>
# Section: stop on the first error and locate the repository, the template and the output page.
$ErrorActionPreference = 'Stop'
$repo     = Split-Path $PSScriptRoot -Parent
$template = Join-Path $PSScriptRoot 'status-page-template.html'
$out      = Join-Path $repo 'master-status.html'

# Section: load the area list.
$a = Get-Content (Join-Path $repo 'areas.json') -Raw | ConvertFrom-Json

# Section: Stage 0 steps. The table in status.md is the single source.
# A state that starts with "Done" counts as done; a state naming "Lead" or "Second" shows as waiting on that person.
$steps = foreach ($l in Get-Content (Join-Path $repo 'status.md')) {
    if ($l -match '^\|\s*(\d+)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*(.*)\|\s*$') {
        $n = [int]$Matches[1]; $step = $Matches[2].Trim(); $state = $Matches[3].Trim(); $note = $Matches[4].Trim() -replace '`', ''
        $kind = if ($state -match '^Done') { 'done' } elseif ($state -match 'Second') { 'second' } elseif ($state -match 'Lead') { 'lead' } else { 'progress' }
        [pscustomobject]@{ n = $n; step = $step; state = $state; kind = $kind; note = $note }
    }
}

# Section: findings. Only the front matter is read (the first 40 lines, between the two --- lines), and only the fields the page uses.
$want = 'id', 'title', 'area', 'rating', 'status', 'owner', 'date_found', 'fix_signoff', 'builder_extract', 'fix_side'
$findings = foreach ($f in Get-ChildItem (Join-Path $repo 'findings') -File -Filter *.md) {
    $h = @{}; $dash = 0
    foreach ($l in Get-Content $f.FullName -TotalCount 40) {
        if ($l -eq '---') { $dash++; if ($dash -ge 2) { break }; continue }
        if ($l -match '^([a-z_]+):\s*(.*)$' -and $want -contains $Matches[1]) { $k = $Matches[1]; $v = $Matches[2].Trim(); if ($v.Length -ge 2 -and $v[0] -eq "'" -and $v[-1] -eq "'") { $v = $v.Substring(1, $v.Length - 2).Replace("''", "'") } elseif ($v.Length -ge 2 -and $v[0] -eq '"' -and $v[-1] -eq '"') { $v = $v.Substring(1, $v.Length - 2) }; $h[$k] = $v }
    }
    $m = [regex]::Match([string]$h.rating, 'critical|high|medium|low|informational', 'IgnoreCase')
    $rating = if ($m.Success) { (Get-Culture).TextInfo.ToTitleCase($m.Value.ToLower()) } else { 'Not rated' }
    [pscustomobject]@{
        id = $h.id; title = $h.title; area = [int]$h.area; rating = $rating; status = $h.status
        owner = $h.owner; found = $h.date_found; signoff = [string]$h.fix_signoff; builder = $h.builder_extract; side = [string]$h.fix_side
    }
}

# Section: gather everything the page needs, embed it into the template and write the page.
$data = [pscustomobject]@{
    built      = (Get-Date).ToString('yyyy-MM-dd h:mm tt')
    authorized = $a.authorized
    meeting    = $a.next_meeting
    areas      = $a.areas
    steps      = @($steps)
    findings   = @($findings)
    notes      = @((Get-Content (Join-Path $repo 'notes.json') -Raw | ConvertFrom-Json).notes)
}
# EscapeHtml writes every <, > and & as a \u escape, so the data line holds none of them. That keeps a value containing
# "<!--" followed by "<script" from switching the page's script block into its double-escaped state and stopping it rendering.
$json = $data | ConvertTo-Json -Depth 6 -Compress -EscapeHandling EscapeHtml
$html = (Get-Content $template -Raw).Replace('/*DATA*/null', $json)
Set-Content $out $html -NoNewline -Encoding utf8
"built $out ($([math]::Round((Get-Item $out).Length/1kb)) KB; $(@($findings).Count) findings, $(@($steps).Count) steps, $(@($a.areas).Count) areas)"
