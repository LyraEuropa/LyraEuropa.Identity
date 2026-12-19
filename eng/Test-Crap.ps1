[CmdletBinding()]
param(
    # Directory holding one Cobertura report per test project (searched recursively).
    [Parameter(Mandatory = $true)]
    [string]$CoverageRoot,
    # One report per test project: the server tests and the client tests.
    [int]$ExpectedReports = 2,
    [string]$ExceptionsPath = (Join-Path $PSScriptRoot 'crap-exceptions.json'),
    [double]$Threshold = 30,
    # Writes the method scores to this CSV, for review; the gate itself never reads it.
    [string]$ReportPath
)

# CRAP gate of the shipped assemblies. Score of a method: CC^2 * (1 - line coverage)^3 + CC, with the cyclomatic
# complexity and the line hits of the coverlet Cobertura reports. The reports of every test project are merged: a
# line is covered when any report ran it. A method above the threshold fails unless crap-exceptions.json admits it
# with a reason and a complexity ceiling; an exception that no longer serves, or whose ceiling is above the method's
# complexity, fails too. Generated code is left out: Razor BuildRenderTree, lambdas and their closure classes, files
# under obj/, *.g.cs, *.g.i.cs, *.Designer.cs and EF Core Migrations/. An async or iterator state machine
# (Type/<Name>d__N.MoveNext) is the code of its source method and is scored under that method's name.

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CoverageReports.psm1') -Force
$invariant = [Globalization.CultureInfo]::InvariantCulture
[Globalization.CultureInfo]::CurrentCulture = $invariant

$reports = @(Read-CoberturaReports -CoverageRoot $CoverageRoot -ExpectedReports $ExpectedReports)

# The identity of a method, or $null for generated code.
function Get-MethodKey([string]$className, [string]$methodName) {
    if ($methodName -eq 'BuildRenderTree') { return $null }
    $owner = $className
    $name = $methodName
    $nested = $className.IndexOf('/')
    if ($nested -ge 0) {
        $owner = $className.Substring(0, $nested)
        $inner = $className.Substring($nested + 1)
        # Closure classes (<>c, <>c__DisplayClass) hold lambda bodies: generated.
        if ($inner.StartsWith('<>c')) { return $null }
        if ($inner -match '^<(?<source>[^>]+)>d__\d+$') {
            if ($Matches.source -like '*b__*') { return $null }
            $name = $Matches.source
        }
        else {
            $owner = $className
        }
    }
    # Lambdas compiled into the type itself.
    if ($name -match '^<[^>]*>b__') { return $null }
    # Local functions: <Outer>g__Inner|n_m, scored as Outer.Inner.
    if ($name -match '^<(?<outer>[^>]+)>g__(?<inner>[^|]+)\|') { $name = "$($Matches.outer).$($Matches.inner)" }
    return "${owner}::$name"
}

function Test-GeneratedFile([string]$file) {
    return ($file -match '(^|/)obj/' -or $file -match '\.(g|g\.i|Designer)\.cs$' -or $file -match '(^|/)Migrations/')
}

# Method key -> merged figures across every report.
$methods = @{}
foreach ($report in $reports) {
    foreach ($class in @($report.Root.packages.package.classes.class | Where-Object { $_ })) {
        $file = Resolve-CoverageFile -FileName ([string]$class.filename) -Sources $report.Sources
        if (Test-GeneratedFile $file) { continue }
        foreach ($method in @($class.methods.method | Where-Object { $_ })) {
            $key = Get-MethodKey ([string]$class.name) ([string]$method.name)
            if ($null -eq $key) { continue }
            $lines = @($method.lines.line | Where-Object { $_ })
            if ($lines.Count -eq 0) { continue }
            $complexity = [double]::Parse([string]$method.complexity, $invariant)
            if (-not $methods.ContainsKey($key)) {
                $methods[$key] = @{ File = $file; Line = [int]$lines[0].number; Complexity = $complexity; Lines = @{} }
            }
            $entry = $methods[$key]
            $entry.Complexity = [Math]::Max($entry.Complexity, $complexity)
            foreach ($line in $lines) {
                $number = "$file#$($line.number)"
                $entry.Lines[$number] = [bool]$entry.Lines[$number] -or ([long]$line.hits -gt 0)
            }
        }
    }
}

$entries = @(foreach ($key in $methods.Keys) {
    $method = $methods[$key]
    $valid = $method.Lines.Count
    $covered = @($method.Lines.Values | Where-Object { $_ }).Count
    $uncovered = 1 - ($covered / $valid)
    [pscustomobject]@{
        Key        = $key
        File       = $method.File
        Line       = $method.Line
        Complexity = $method.Complexity
        Coverage   = $covered / $valid
        Score      = ($method.Complexity * $method.Complexity * [Math]::Pow($uncovered, 3)) + $method.Complexity
    }
})
if ($entries.Count -eq 0) {
    throw 'The coverage reports hold no scorable method.'
}

if ($ReportPath) {
    $entries | Sort-Object Score -Descending | Export-Csv -LiteralPath $ReportPath -NoTypeInformation -Encoding utf8
}

$exceptions = @()
if (Test-Path -LiteralPath $ExceptionsPath) {
    $exceptions = @((Get-Content -LiteralPath $ExceptionsPath -Raw | ConvertFrom-Json).exceptions | Where-Object { $_ })
}

$failures = [Collections.Generic.List[string]]::new()
$byKey = @{}
foreach ($exception in $exceptions) {
    if ([string]::IsNullOrWhiteSpace([string]$exception.method)) {
        $failures.Add('An exception names no method.')
        continue
    }
    if ($byKey.ContainsKey($exception.method)) {
        $failures.Add("$($exception.method) is admitted twice.")
    }
    $byKey[$exception.method] = $exception
    if ([string]::IsNullOrWhiteSpace([string]$exception.reason)) {
        $failures.Add("$($exception.method) is admitted without a reason.")
    }
}

$used = @{}
foreach ($entry in $entries | Where-Object Score -gt $Threshold | Sort-Object Score -Descending) {
    $exception = $byKey[$entry.Key]
    $where = "$($entry.File):$($entry.Line)"
    if ($null -eq $exception) {
        $failures.Add(('{0} scores {1:N1} (complexity {2}, lines covered {3:P0}) above {4}, {5}: split it or cover it.' -f
            $entry.Key, $entry.Score, $entry.Complexity, $entry.Coverage, $Threshold, $where))
        continue
    }
    $used[$entry.Key] = $entry.Complexity
    if ($entry.Complexity -gt [double]$exception.complexity) {
        $failures.Add("$($entry.Key) grew to complexity $($entry.Complexity), above its admitted ceiling $($exception.complexity), ${where}.")
    }
}

foreach ($exception in $exceptions | Where-Object { $_.method }) {
    if (-not $used.ContainsKey($exception.method)) {
        $failures.Add("$($exception.method) no longer scores above $Threshold (or is gone): remove its exception.")
    }
    elseif ($used[$exception.method] -lt [double]$exception.complexity) {
        $failures.Add("$($exception.method) is down to complexity $($used[$exception.method]): lower its ceiling from $($exception.complexity).")
    }
}

if ($failures.Count -gt 0) {
    # Plain text on the error stream, then a failing exit code: a thrown message is wrapped to the console width.
    [Console]::Error.WriteLine("CRAP gate failed ($($failures.Count)):`n  " + ($failures -join "`n  "))
    exit 1
}

$top = $entries | Sort-Object Score -Descending | Select-Object -First 1
Write-Host ('CRAP gate passed: {0} methods scored from {1} report(s), none above {2} outside the {3} justified exception(s); highest {4:N1} ({5}).' -f
    $entries.Count, $reports.Count, $Threshold, $exceptions.Count, $top.Score, $top.Key)
