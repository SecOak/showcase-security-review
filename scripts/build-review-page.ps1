<#
.SYNOPSIS
Builds weekly-review.html: the one page for the weekly review, showing every area and under it every finding with its full text.

.DESCRIPTION
Reads areas.json, notes.json, the finding files and any reports\area-NN-summary-*.html, embeds them in the page template and writes the page
to the repository root. Run it after any change to those sources, then refresh the page. It takes no parameters and changes only its output file.

.OUTPUTS
One line naming the page built, its size, and how many findings and areas it holds.
#>
# Section: stop on the first error and locate the repository, the template and the output page.
$ErrorActionPreference = 'Stop'
$repo     = Split-Path $PSScriptRoot -Parent
$template = Join-Path $PSScriptRoot 'review-page-template.html'
$out      = Join-Path $repo 'weekly-review.html'

# Section: load the area list that the page is built around.
$a = Get-Content (Join-Path $repo 'areas.json') -Raw | ConvertFrom-Json

function Unquote([string]$v) {
    <#
    .SYNOPSIS
    Removes one pair of surrounding single or double quotes from a front matter value.
    .PARAMETER v
    The raw text after the colon on a front matter line.
    .OUTPUTS
    The trimmed text without its outer quotes, with escaped inner quotes restored. Unquoted text is returned trimmed.
    #>
    $v = $v.Trim()
    if ($v.Length -ge 2 -and $v[0] -eq "'" -and $v[-1] -eq "'") { return $v.Substring(1, $v.Length - 2).Replace("''", "'") }
    if ($v.Length -ge 2 -and $v[0] -eq '"' -and $v[-1] -eq '"') { return $v.Substring(1, $v.Length - 2).Replace('\\', '\').Replace('\"', '"') }
    $v
}

# Section: build a Markdown converter that refuses raw HTML, so a finding file cannot plant script in the page.
# ConvertFrom-Markdown passes raw HTML straight through, so the Markdig library it ships with is called directly.
$null = ConvertFrom-Markdown -InputObject 'load'   # Loads the Markdig assembly that PowerShell 7 bundles.
$builder = [Markdig.MarkdownPipelineBuilder]::new()
$null = [Markdig.MarkdownExtensions]::UsePipeTables($builder)
$null = [Markdig.MarkdownExtensions]::UseEmphasisExtras($builder)
$null = [Markdig.MarkdownExtensions]::UseTaskLists($builder)
$null = [Markdig.MarkdownExtensions]::UseAutoLinks($builder)
$null = [Markdig.MarkdownExtensions]::DisableHtml($builder)
$safeMarkdown = $builder.Build()

function ConvertTo-SafeHtml {
    <#
    .SYNOPSIS
        Turns a finding's Markdown body into HTML that is safe to place in the review page.
    .DESCRIPTION
        Raw HTML in the Markdown is shown as text instead of being rendered. A link address (href) whose
        scheme is not http, https or mailto (for example javascript: or data:) is replaced with "#".
        An image address (src) is kept only when it is relative: any address with a scheme, or one that
        starts with // or \\, is replaced with "#", so opening the page never calls a third party.
    .PARAMETER Markdown
        The Markdown text of one finding, without its front matter.
    #>
    param([string]$Markdown)
    # Convert with raw HTML disabled.
    $html = [Markdig.Markdown]::ToHtml($Markdown, $safeMarkdown)
    # Neutralise link and image addresses: links may use http, https or mailto; images must be relative.
    [regex]::Replace($html, '(?i)\b(href|src)="([^"]*)"', {
            param($m)
            # Decode entities and strip whitespace and control characters first, because browsers ignore them inside a scheme.
            $address = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value) -replace '[\s\x00-\x1f]', ''
            $hasScheme = $address -match '^[a-z][a-z0-9+.\-]*:'
            if ($m.Groups[1].Value -ieq 'src') {
                # Images: a scheme or a protocol-relative address would load from another host, so only relative addresses survive.
                if ($hasScheme -or $address -match '^[/\\]{2}') { return 'src="#"' } else { return $m.Value }
            }
            # Links: only http, https and mailto may carry a scheme.
            if ($hasScheme -and $address -notmatch '^(https?|mailto):') { $m.Groups[1].Value + '="#"' } else { $m.Value }
        })
}

# Section: read every finding file's front matter and body into one record each.
$want = 'id', 'title', 'area', 'rating', 'status', 'owner', 'date_found', 'fix_signoff', 'fix_side', 'affected_assets', 'status_evidence', 'imported_from'
$findings = foreach ($f in Get-ChildItem (Join-Path $repo 'findings') -File -Filter *.md) {
    $lines = Get-Content $f.FullName
    $h = @{}; $dash = 0; $bodyStart = 0
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $l = $lines[$i]
        if ($l -eq '---') { $dash++; if ($dash -ge 2) { $bodyStart = $i + 1; break }; continue }
        if ($l -match '^([a-z_]+):\s*(.*)$' -and $want -contains $Matches[1]) { $h[$Matches[1]] = Unquote $Matches[2] }
    }
    $m = [regex]::Match([string]$h.rating, 'critical|high|medium|low|informational', 'IgnoreCase')
    $rating = if ($m.Success) { (Get-Culture).TextInfo.ToTitleCase($m.Value.ToLower()) } else { 'Not rated' }
    $body = ($lines[$bodyStart..($lines.Count - 1)] -join "`n").Trim()
    $html = (ConvertTo-SafeHtml -Markdown $body) -replace '<(/?)h2', '<$1h4'
    [pscustomobject]@{
        id = $h.id; title = $h.title; area = [int]$h.area; rating = $rating; ratingText = ([string]$h.rating -replace '\*', '')
        status = $h.status; owner = $h.owner; found = $h.date_found; signoff = [string]$h.fix_signoff; side = [string]$h.fix_side
        assets = ([string]$h.affected_assets).Trim('[', ']'); statusEvidence = [string]$h.status_evidence; body = $html
    }
}

# Section: find the newest area summary page per area (reports\area-NN-summary-<date>.html) so the review page can link to it.
$summaries = @{}
foreach ($s in Get-ChildItem (Join-Path $repo 'reports') -File -Filter 'area-*-summary-*.html' | Sort-Object Name) {
    if ($s.Name -match '^area-(\d+[a-z]?)-summary-') { $summaries[$Matches[1].TrimStart('0')] = 'reports/' + $s.Name }
}

# Section: gather everything the page needs, embed it into the template and write the page.
$data = [pscustomobject]@{
    built     = (Get-Date).ToString('yyyy-MM-dd h:mm tt')
    meeting   = $a.next_meeting
    areas     = $a.areas
    findings  = @($findings)
    notes     = @((Get-Content (Join-Path $repo 'notes.json') -Raw | ConvertFrom-Json).notes)
    summaries = $summaries
}
# EscapeHtml writes every <, > and & as a \u escape, so the data line holds none of them. That keeps a value containing
# "<!--" followed by "<script" from switching the page's script block into its double-escaped state and stopping it rendering.
$json = $data | ConvertTo-Json -Depth 6 -Compress -EscapeHandling EscapeHtml
$html = (Get-Content $template -Raw).Replace('/*DATA*/null', $json)
Set-Content $out $html -NoNewline -Encoding utf8
"built $out ($([math]::Round((Get-Item $out).Length/1kb)) KB; $(@($findings).Count) findings, $(@($a.areas).Count) areas)"
