<#
.SYNOPSIS
Builds plan-overview.html (the lead reviewer's working copy) and plan-overview-second.html (the second reviewer's read-only copy).

.DESCRIPTION
Converts PLAN.md to HTML with pandoc and embeds it in the page template, once per reviewer copy. Run it again whenever the plan changes.
It changes only its two output files in the repository root.

.PARAMETER Pandoc
Command name or full path of pandoc. Defaults to "pandoc", which must then be on the path.

.OUTPUTS
One line per page built, with its path and size.
#>
param([string]$Pandoc = 'pandoc')
# Section: stop on the first error and locate the repository, the plan, the template and the output page.
$ErrorActionPreference = 'Stop'
$repo     = Split-Path $PSScriptRoot -Parent
$plan     = Join-Path $repo 'PLAN.md'
$template = Join-Path $PSScriptRoot 'plan-page-template.html'
$out      = Join-Path $repo 'plan-overview.html'

# Section: convert the plan to an HTML fragment; stop if pandoc returns nothing, because an empty plan would otherwise build silently.
$body = (& $Pandoc -f gfm -t html $plan) -join "`n"
if (-not $body) { throw 'pandoc returned nothing' }
$built = (Get-Date).ToString('yyyy-MM-dd h:mm tt')

# Section: put the plan text and the build time into the template.
$base = (Get-Content $template -Raw).Replace('<!--PLAN-->', $body).Replace('<!--BUILT-->', $built)
# Section: the two copies. The lead's working copy keeps the <!--L--> blocks; the second reviewer's copy keeps the <!--S--> blocks and is read-only.
$variants = @(
    @{ out = $out; who = "Lead reviewer's working copy"; drop = 'S'; ro = 'false' },
    @{ out = (Join-Path $repo 'plan-overview-second.html'); who = "Second reviewer's copy"; drop = 'L'; ro = 'true' }
)
foreach ($v in $variants) {
    # Drop the other copy's blocks, name this copy, set its read-only flag, write the page and report it.
    $html = [regex]::Replace($base, "(?s)<!--$($v.drop)-->.*?<!--/$($v.drop)-->", '')
    $html = $html.Replace('<!--WHO-->', $v.who).Replace('false/*RO*/', $v.ro)
    Set-Content $v.out $html -NoNewline -Encoding utf8
    "built $($v.out) ($([math]::Round((Get-Item $v.out).Length/1kb)) KB)"
}
