[CmdletBinding()]
param()

# Proves the CRAP gate both ways: the pass fixture is accepted (generated code and an admitted async method
# included), the merged fixture is accepted only because its two reports are merged, and every other fixture holds
# exactly one fault the gate must reject, for that fault's reason.

$ErrorActionPreference = 'Stop'
$gate = Join-Path $PSScriptRoot 'Test-Crap.ps1'
$root = Join-Path $PSScriptRoot 'fixtures/crap'

function Invoke-Gate([string]$name, [int]$expectedReports = 1) {
    $fixture = Join-Path $root $name
    $exceptions = Join-Path (Join-Path $root ($name -split '/')[0]) 'exceptions.json'
    $output = & pwsh -NoProfile -File $gate -CoverageRoot $fixture -ExpectedReports $expectedReports -ExceptionsPath $exceptions 2>&1 | Out-String
    $code = $LASTEXITCODE
    # An expected failure must not leave its exit code to the CI step that runs this script.
    $global:LASTEXITCODE = 0
    return [pscustomobject]@{ Code = $code; Output = $output }
}

function Assert-Accepted([string]$name, [int]$expectedReports = 1) {
    $run = Invoke-Gate $name $expectedReports
    if ($run.Code -ne 0) {
        throw "The CRAP gate rejected the $name fixture:`n$($run.Output)"
    }
}

function Assert-Rejected([string]$name, [string]$reason, [int]$expectedReports = 1) {
    $run = Invoke-Gate $name $expectedReports
    if ($run.Code -eq 0) {
        throw "The CRAP gate accepted the $name fixture."
    }
    # A thrown message comes back wrapped to the console width, with colour codes and a gutter: compare the words only.
    $words = ($run.Output -replace '\x1b\[[0-9;?]*[A-Za-z]', '' -replace '\s\|\s', ' ' -replace '\s+', ' ')
    if (-not $words.Contains($reason)) {
        throw "The CRAP gate rejected the $name fixture for another reason than '$reason':`n$($run.Output)"
    }
}

Assert-Accepted 'pass'
Assert-Accepted 'merged' 2
# Half of the merged fixture alone must fail, or the merged fixture would not prove the merge.
Assert-Rejected 'merged/server' 'Fixture.Shared::Decide scores 70.0'
Assert-Rejected 'unadmitted' 'Fixture.Big::Decide scores 31.0'
Assert-Rejected 'stale' 'Fixture.Small::Run no longer scores above 30'
Assert-Rejected 'grown' 'Fixture.Table::LoadAsync grew to complexity 40'
Assert-Rejected 'loose' 'Fixture.Table::LoadAsync is down to complexity 40'
Assert-Rejected 'unjustified' 'Fixture.Table::LoadAsync is admitted without a reason'
Assert-Rejected 'duplicate' 'Fixture.Table::LoadAsync is admitted twice'
Assert-Rejected 'empty' 'holds no class'
Assert-Rejected 'missing' 'Expected 2 Cobertura report(s)' 2

Write-Host 'CRAP gate fixtures passed: pass and merged accepted; half of merged, unadmitted, stale, grown, loose, unjustified, duplicate, empty and missing rejected for their own reason.'
