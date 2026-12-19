[CmdletBinding()]
param(
    # Directory holding one Cobertura report and one TRX report per test project (searched recursively).
    [Parameter(Mandatory = $true)]
    [string]$CoverageRoot,
    # One report per test project: the server tests and the client tests.
    [int]$ExpectedReports = 2,
    [int]$MinimumTests = 200,
    [ValidateRange(0, 1)][double]$MinimumLineRate = 0.80,
    [ValidateRange(0, 1)][double]$MinimumBranchRate = 0.70,
    # Zero blind spot: a source file absent from both lists must have every line and every branch run; a file of
    # the baseline may only shrink its gaps, a file of the exceptions keeps exactly the gaps its reason admits.
    [string]$BaselinePath = (Join-Path $PSScriptRoot 'coverage-baseline.json'),
    [string]$ExceptionsPath = (Join-Path $PSScriptRoot 'coverage-exceptions.json'),
    # Rewrites the baseline with the measured gaps, refusing any file whose gaps grew or that has no entry yet.
    # Without a baseline file, seeds it with every gap measured today.
    [switch]$UpdateBaseline
)

# Coverage gate of the shipped assemblies. A gap is a line never run or a branch outcome never taken, counted per
# source file over the union of the test projects' reports: a line counts once, with its best reading (the most
# hits, the fewest missed outcomes). Cobertura gives a count of outcomes taken, not which ones, so two reports that
# each take a different outcome of the same line still count the outcome the best one missed.

$ErrorActionPreference = 'Stop'
[Globalization.CultureInfo]::CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
Import-Module (Join-Path $PSScriptRoot 'CoverageReports.psm1') -Force

$reports = @(Read-CoberturaReports -CoverageRoot $CoverageRoot -ExpectedReports $ExpectedReports)

# The coverage must come from passing runs: one TRX per report, every executed test passed.
$resolvedRoot = Resolve-Path -LiteralPath $CoverageRoot
$trxFiles = @(Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File -Filter '*.trx')
if ($trxFiles.Count -ne $ExpectedReports) {
    throw "Expected $ExpectedReports TRX report(s) under $resolvedRoot, found $($trxFiles.Count)."
}
$passed = 0
foreach ($trxFile in $trxFiles) {
    [xml]$trx = Get-Content -LiteralPath $trxFile.FullName -Raw
    $counters = $trx.TestRun.ResultSummary.Counters
    if ($null -eq $counters -or [int]$counters.executed -le 0 -or [int]$counters.passed -ne [int]$counters.executed) {
        throw "$($trxFile.FullName) is not a fully passing run."
    }
    $passed += [int]$counters.passed
}
if ($passed -lt $MinimumTests) {
    throw "Expected at least $MinimumTests passing tests, found $passed."
}

# Source file -> assembly and line number -> best reading over every report.
$fileLines = @{}
$fileAssembly = @{}
$assemblies = @{}
foreach ($report in $reports) {
    foreach ($package in @($report.Root.packages.package)) {
        # An assembly without any coverable line (records and constants only) is still listed, with no figure.
        if (-not $assemblies.ContainsKey([string]$package.name)) {
            $assemblies[[string]$package.name] = @{ Lines = 0; LinesRun = 0; Branches = 0; BranchesTaken = 0 }
        }
        foreach ($class in @($package.classes.class | Where-Object { $_ })) {
            if ([string]::IsNullOrWhiteSpace([string]$class.filename)) {
                throw "A class of $($report.Path) has no source filename."
            }
            $file = Resolve-CoverageFile -FileName ([string]$class.filename) -Sources $report.Sources
            if (-not $fileLines.ContainsKey($file)) {
                $fileLines[$file] = @{}
                $fileAssembly[$file] = [string]$package.name
            }
            foreach ($line in @($class.lines.line | Where-Object { $_ })) {
                $number = [int]$line.number
                $hits = [long]$line.hits
                $missed = 0
                $total = 0
                if ([string]$line.'condition-coverage' -match '\((?<taken>\d+)/(?<total>\d+)\)') {
                    $total = [int]$Matches.total
                    $missed = $total - [int]$Matches.taken
                }
                $known = $fileLines[$file][$number]
                if ($null -eq $known) {
                    $fileLines[$file][$number] = @{ Hits = $hits; Missed = $missed; Total = $total }
                }
                else {
                    $known.Hits = [Math]::Max($known.Hits, $hits)
                    if ($total -gt 0 -and ($known.Total -eq 0 -or $missed -lt $known.Missed)) {
                        $known.Missed = $missed
                        $known.Total = $total
                    }
                }
            }
        }
    }
}
if ($fileLines.Count -eq 0) {
    throw 'The coverage reports contain no source file.'
}

# Gaps per file, and line and branch figures per assembly.
$gaps = [ordered]@{}
foreach ($file in $fileLines.Keys | Sort-Object) {
    $lines = @($fileLines[$file].Values)
    $missedLines = @($lines | Where-Object { $_.Hits -eq 0 }).Count
    $missedBranches = [int](($lines | Measure-Object -Property Missed -Sum).Sum)
    if ($missedLines -gt 0 -or $missedBranches -gt 0) {
        $gaps[$file] = [ordered]@{ lines = $missedLines; branches = $missedBranches }
    }
    $name = $fileAssembly[$file]
    if (-not $assemblies.ContainsKey($name)) {
        $assemblies[$name] = @{ Lines = 0; LinesRun = 0; Branches = 0; BranchesTaken = 0 }
    }
    $figures = $assemblies[$name]
    $figures.Lines += $lines.Count
    $figures.LinesRun += $lines.Count - $missedLines
    $figures.Branches += [int](($lines | Measure-Object -Property Total -Sum).Sum)
    $figures.BranchesTaken += [int](($lines | Measure-Object -Property Total -Sum).Sum) - $missedBranches
}

function Read-GapList([string]$path, [string]$property, [Collections.Generic.List[string]]$failures) {
    $map = [ordered]@{}
    if (Test-Path -LiteralPath $path) {
        foreach ($entry in @((Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).$property | Where-Object { $_ })) {
            $file = [string]$entry.file
            if ([string]::IsNullOrWhiteSpace($file)) { $failures.Add("An entry of $path names no file."); continue }
            if ($map.Contains($file)) { $failures.Add("$file is listed twice in $path.") }
            $map[$file] = $entry
        }
    }
    return $map
}

$failures = [Collections.Generic.List[string]]::new()
$baseline = Read-GapList $BaselinePath 'files' $failures
$admitted = Read-GapList $ExceptionsPath 'exceptions' $failures

foreach ($file in $admitted.Keys) {
    $entry = $admitted[$file]
    if ([string]::IsNullOrWhiteSpace([string]$entry.reason)) {
        $failures.Add("$file is admitted without a reason.")
    }
    if ($baseline.Contains($file)) {
        $failures.Add("$file is both in the baseline and in the exceptions: keep one.")
    }
    $lines = $gaps[$file].lines ?? 0
    $branches = $gaps[$file].branches ?? 0
    if ($lines -gt [int]$entry.lines -or $branches -gt [int]$entry.branches) {
        $failures.Add("$file has $lines line(s) and $branches branch(es) uncovered, more than the $($entry.lines) and $($entry.branches) its exception admits.")
    }
    elseif ($lines -lt [int]$entry.lines -or $branches -lt [int]$entry.branches) {
        $failures.Add("$file is down to $lines line(s) and $branches branch(es) uncovered: lower or remove its exception from $($entry.lines) and $($entry.branches).")
    }
}

# Without a baseline file yet, an update seeds it with every gap measured today.
$seeding = $UpdateBaseline -and -not (Test-Path -LiteralPath $BaselinePath)
foreach ($file in $gaps.Keys) {
    if ($admitted.Contains($file)) { continue }
    $gap = $gaps[$file]
    $allowed = $baseline[$file]
    if ($null -eq $allowed) {
        if ($seeding) { continue }
        $failures.Add("$file has $($gap.lines) line(s) never run and $($gap.branches) branch(es) never taken: cover them.")
    }
    elseif ($gap.lines -gt [int]$allowed.lines -or $gap.branches -gt [int]$allowed.branches) {
        $failures.Add("$file has $($gap.lines) line(s) and $($gap.branches) branch(es) uncovered, more than the $($allowed.lines) and $($allowed.branches) of the baseline.")
    }
}

if ($UpdateBaseline) {
    if ($failures.Count -gt 0) {
        [Console]::Error.WriteLine("The baseline cannot absorb these gaps ($($failures.Count)):`n  " + ($failures -join "`n  "))
        exit 1
    }
    $files = @($gaps.Keys | Where-Object { -not $admitted.Contains($_) } | ForEach-Object {
        [ordered]@{ file = $_; lines = $gaps[$_].lines; branches = $gaps[$_].branches }
    })
    $document = [ordered]@{
        '$comment' = 'Shipped source files not yet fully covered: lines never run and branch outcomes never taken. The list may only shrink; a file absent from it must be fully covered. Rewritten by eng/Test-Coverage.ps1 -UpdateBaseline.'
        files      = $files
    }
    # LF line endings, as the repository stores them, whatever the platform.
    (($document | ConvertTo-Json -Depth 4) -replace "`r`n", "`n") + "`n" | Set-Content -LiteralPath $BaselinePath -Encoding utf8NoBOM -NoNewline
    Write-Host "Coverage baseline rewritten: $($files.Count) file(s) with gaps."
}
else {
    foreach ($file in $baseline.Keys) {
        $entry = $baseline[$file]
        $lines = $gaps[$file].lines ?? 0
        $branches = $gaps[$file].branches ?? 0
        if ([int]$entry.lines -eq 0 -and [int]$entry.branches -eq 0) {
            $failures.Add("$file is in the baseline with no gap: remove it.")
        }
        elseif ($lines -lt [int]$entry.lines -or $branches -lt [int]$entry.branches) {
            $failures.Add("$file is down to $lines line(s) and $branches branch(es) uncovered: shrink the baseline (eng/Test-Coverage.ps1 -UpdateBaseline).")
        }
    }
}

$totalLines = 0
$totalRun = 0
$totalBranches = 0
$totalTaken = 0
foreach ($name in $assemblies.Keys | Sort-Object) {
    $figures = $assemblies[$name]
    $totalLines += $figures.Lines
    $totalRun += $figures.LinesRun
    $totalBranches += $figures.Branches
    $totalTaken += $figures.BranchesTaken
    if ($figures.Lines -eq 0) {
        Write-Host "${name}: no coverable line."
        continue
    }
    $branchText = if ($figures.Branches -gt 0) { '{0:P2}' -f ($figures.BranchesTaken / $figures.Branches) } else { 'n/a' }
    Write-Host ('{0}: lines {1:P2} ({2}/{3}), branches {4} ({5}/{6}).' -f $name, ($figures.LinesRun / $figures.Lines),
        $figures.LinesRun, $figures.Lines, $branchText, $figures.BranchesTaken, $figures.Branches)
}
$lineRate = $totalRun / $totalLines
$branchRate = if ($totalBranches -gt 0) { $totalTaken / $totalBranches } else { 1 }
if ($lineRate -lt $MinimumLineRate) {
    $failures.Add(('Line coverage {0:P2} is below the floor {1:P0}.' -f $lineRate, $MinimumLineRate))
}
if ($branchRate -lt $MinimumBranchRate) {
    $failures.Add(('Branch coverage {0:P2} is below the floor {1:P0}.' -f $branchRate, $MinimumBranchRate))
}

if ($failures.Count -gt 0) {
    # Plain text on the error stream, then a failing exit code: a thrown message is wrapped to the console width.
    [Console]::Error.WriteLine("Coverage gate failed ($($failures.Count)):`n  " + ($failures -join "`n  "))
    exit 1
}

Write-Host ('Coverage gate passed: {0} tests, {1} files from {2} report(s), lines {3:P2}, branches {4:P2}; {5} file(s) in the baseline, {6} admitted exception(s).' -f
    $passed, $fileLines.Count, $reports.Count, $lineRate, $branchRate, $baseline.Count, $admitted.Count)
