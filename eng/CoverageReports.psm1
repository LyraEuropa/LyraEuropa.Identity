# Reads the coverlet Cobertura reports shared by the coverage gate (Test-Coverage.ps1) and the CRAP gate
# (Test-Crap.ps1).
#
# Each test project writes its own report, and a source file can be run by several of them (the server and the
# client tests both load the contracts assembly). A file is therefore named by its path relative to the repository
# root, rebuilt from the report's <source> and the class filename: two reports rooted at different sources then
# name the same file the same way, and its lines are merged instead of counted twice.

# The repository root, parent of eng/.
$script:RepositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

<#
.SYNOPSIS
Loads the Cobertura reports under a directory and checks that each one really holds coverage.
.DESCRIPTION
coverlet.MTP timestamps its report (coverage.cobertura.<yyMMddHHmmssfff>.xml), so the name is matched by pattern.
The report count must equal ExpectedReports: a missing report would drop the files only its test project runs, and
an extra one means two runs landed in the same folder. A report without any class means the collection failed:
coverlet instruments the test output in place, and another process holding those assemblies leaves an empty report
while the tests still pass.
#>
function Read-CoberturaReports {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$CoverageRoot,
        [Parameter(Mandatory = $true)][int]$ExpectedReports
    )

    $resolvedRoot = Resolve-Path -LiteralPath $CoverageRoot
    $files = @(Get-ChildItem -LiteralPath $resolvedRoot -Recurse -File -Filter 'coverage.cobertura*.xml' |
        Where-Object FullName -NotMatch '[\\/](In|Out)[\\/]' | Sort-Object FullName)
    if ($files.Count -ne $ExpectedReports) {
        throw "Expected $ExpectedReports Cobertura report(s) under $resolvedRoot, found $($files.Count)."
    }

    foreach ($file in $files) {
        [xml]$document = Get-Content -LiteralPath $file.FullName -Raw
        $root = $document.coverage
        if ($null -eq $root) {
            throw "$($file.FullName) has no Cobertura coverage root."
        }
        if (@($root.packages.package.classes.class | Where-Object { $_ }).Count -eq 0) {
            throw "$($file.FullName) holds no class: coverage was not collected (another process probably held the test assemblies)."
        }
        [pscustomobject]@{
            Path     = $file.FullName
            Root     = $root
            Sources  = @($root.sources.source | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
    }
}

<#
.SYNOPSIS
The path of a class file relative to the repository root, with forward slashes.
.DESCRIPTION
A rooted filename is used as is; a relative one is joined to the report source that holds it (the first source
when none does). A path outside the repository stays absolute; a report without any source (the gate
fixtures) keeps the filename as written.
#>
function Resolve-CoverageFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [AllowEmptyCollection()][string[]]$Sources = @()
    )

    if ([IO.Path]::IsPathRooted($FileName)) {
        $full = $FileName
    }
    elseif ($Sources.Count -eq 0) {
        return $FileName.Replace('\', '/')
    }
    else {
        $full = Join-Path $Sources[0] $FileName
        foreach ($source in $Sources) {
            $candidate = Join-Path $source $FileName
            if (Test-Path -LiteralPath $candidate) { $full = $candidate; break }
        }
    }

    $full = [IO.Path]::GetFullPath($full)
    $relative = [IO.Path]::GetRelativePath($script:RepositoryRoot, $full)
    if ($relative.StartsWith('..') -or [IO.Path]::IsPathRooted($relative)) {
        return $full.Replace('\', '/')
    }
    return $relative.Replace('\', '/')
}

Export-ModuleMember -Function Read-CoberturaReports, Resolve-CoverageFile
