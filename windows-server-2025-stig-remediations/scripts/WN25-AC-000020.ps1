<#
.SYNOPSIS
    Windows Server 2025 must have the number of allowed bad logon attempts configured to
    three or less.

.DESCRIPTION
    Difficulty: Hard. Three bad passwords lock the account. If SSH or RDP is open to the
    internet, an attacker can lock you out. Restrict access first.

    The script checks the setting, saves the original value, applies the fix, and
    checks it again. Running it twice is safe.

.PARAMETER Check
    Report pass or fail without changing anything.

.PARAMETER Rollback
    Put back the value that was saved before the fix.

.EXAMPLE
    PS C:\> .\WN25-AC-000020.ps1 -Check

.EXAMPLE
    PS C:\> .\WN25-AC-000020.ps1

.EXAMPLE
    PS C:\> .\WN25-AC-000020.ps1 -Rollback

.NOTES
    Author          : Randy Diaz
    GitHub          : https://github.com/Randy-Diaz
    LinkedIn        : https://www.linkedin.com/in/randy-r-diaz/
    STIG-ID         : WN25-AC-000020
    Vulnerability ID: V-278034
    Severity        : CAT II
    Benchmark       : Microsoft Windows Server 2025 STIG V1R4
    Documentation   : https://stigaview.com/products/winserv2025/v1r1/WN25-AC-000020/
    Exit codes      : 0 = compliant or completed, 1 = not compliant or failed
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Fix')]
param (
    [Parameter(ParameterSetName = 'Check')]
    [switch]$Check,

    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$Rollback
)

$ErrorActionPreference = 'Stop'
$StigId     = 'WN25-AC-000020'
$BackupFile = "$env:SystemRoot\Logs\STIG-Backup\$StigId.json"

$Area    = 'SECURITYPOLICY'
$Section = 'System Access'
$Setting = 'LockoutBadCount'
$Target  = '3'

function Invoke-Secedit ([string[]]$Arguments) {
    secedit.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit failed with exit code $LASTEXITCODE. See $env:SystemRoot\security\logs\scesrv.log" }
}

function Get-PolicyValue {
    $file = Join-Path $env:TEMP "stig-$([guid]::NewGuid()).inf"
    try {
        Invoke-Secedit '/export', '/areas', $Area, '/cfg', $file, '/quiet'
        $line = Get-Content -LiteralPath $file | Where-Object { $_ -match "^\s*$Setting\s*=" } | Select-Object -First 1
        if ($line) { ($line -split '=', 2)[1].Trim() }
    }
    finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue -WhatIf:$false -Confirm:$false }
}

function Set-PolicyValue ([string]$Value) {
    $id = [guid]::NewGuid(); $inf = Join-Path $env:TEMP "stig-$id.inf"; $db = Join-Path $env:TEMP "stig-$id.sdb"
    try {
        @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', "[$Section]", "$Setting = $Value") |
            Set-Content -LiteralPath $inf -Encoding Unicode
        Invoke-Secedit '/configure', '/db', $db, '/cfg', $inf, '/areas', $Area, '/quiet'
    }
    finally { Get-ChildItem -Path $env:TEMP -Filter "stig-$id*" | Remove-Item -ErrorAction SilentlyContinue }
}

function Get-Current {
    $value = Get-PolicyValue
    [pscustomobject]@{ Name = $Setting; Value = $value; Compliant = ($null -ne $value) -and [bool]($value | ForEach-Object { [int]$_ -ge 1 -and [int]$_ -le 3 }) }
}

function Set-Fix { Set-PolicyValue $Target }

function Restore-Original ($Saved) {
    if ($null -eq $Saved.Value) { throw 'The original value was not set, so there is nothing to restore.' }
    Set-PolicyValue $Saved.Value
}

function Show-Result ($Items) {
    foreach ($i in $Items) {
        $shown  = if ($null -eq $i.Value -or "$($i.Value)" -eq '') { '(not set)' } else { ("$($i.Value)" -replace '\s+', ' ') }
        if ($shown.Length -gt 90) { $shown = $shown.Substring(0, 87) + '...' }
        $status = if ($i.Compliant) { 'PASS' } else { 'FAIL' }
        Write-Host "[$status] $StigId  $($i.Name) = $shown"
    }
}

$current   = @(Get-Current)
$compliant = -not ($current | Where-Object { -not $_.Compliant })
Show-Result $current

if ($Check) { exit [int](-not $compliant) }

if ($Rollback) {
    if (-not (Test-Path -LiteralPath $BackupFile)) { Write-Warning "No backup found at $BackupFile"; exit 1 }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Roll back $StigId")) {
        $saved = Get-Content -LiteralPath $BackupFile -Raw | ConvertFrom-Json
        Restore-Original $saved
        Remove-Item -LiteralPath $BackupFile -Confirm:$false
        Write-Host "$StigId was rolled back."
        Show-Result @(Get-Current)
    }
    exit 0
}

if ($compliant) { Write-Host 'Already compliant. Nothing was changed.'; exit 0 }

if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Apply $StigId")) {
    # Save the original values once, so running this twice cannot overwrite them.
    if (-not (Test-Path -LiteralPath $BackupFile)) {
        New-Item -Path (Split-Path $BackupFile) -ItemType Directory -Force -Confirm:$false | Out-Null
        ConvertTo-Json -InputObject $current -Depth 4 | Set-Content -LiteralPath $BackupFile -Encoding UTF8 -Confirm:$false
    }
    Set-Fix
    $after = @(Get-Current)
    Show-Result $after
    if ($after | Where-Object { -not $_.Compliant }) { Write-Warning 'The setting did not apply.'; exit 1 }
    Write-Host "$StigId was applied."
}
exit 0
