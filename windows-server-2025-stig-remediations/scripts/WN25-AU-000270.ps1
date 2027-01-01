<#
.SYNOPSIS
    Windows Server 2025 must be configured to audit Policy Change - Audit Policy Change
    failures.

.DESCRIPTION
    Difficulty: Easy. No user impact expected.

    The script checks the setting, saves the original value, applies the fix, and
    checks it again. Running it twice is safe.

.PARAMETER Check
    Report pass or fail without changing anything.

.PARAMETER Rollback
    Put back the value that was saved before the fix.

.EXAMPLE
    PS C:\> .\WN25-AU-000270.ps1 -Check

.EXAMPLE
    PS C:\> .\WN25-AU-000270.ps1

.EXAMPLE
    PS C:\> .\WN25-AU-000270.ps1 -Rollback

.NOTES
    Author          : Randy Diaz
    GitHub          : https://github.com/Randy-Diaz
    LinkedIn        : https://www.linkedin.com/in/randy-r-diaz/
    STIG-ID         : WN25-AU-000270
    Vulnerability ID: V-278067
    Severity        : CAT II
    Benchmark       : Microsoft Windows Server 2025 STIG V1R4
    Documentation   : https://stigaview.com/products/winserv2025/v1r1/WN25-AU-000270/
    Exit codes      : 0 = compliant or completed, 1 = not compliant or failed
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Fix')]
param (
    [Parameter(ParameterSetName = 'Check')]
    [switch]$Check,

    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$Rollback
)

$ErrorActionPreference = 'Stop'
$StigId     = 'WN25-AU-000270'
$BackupFile = "$env:SystemRoot\Logs\STIG-Backup\$StigId.json"

$Subcategory = '{0CCE922F-69AE-11D9-BED3-505054503030}'   # Audit Policy Change
$Need        = 'Failure'

function Get-Current {
    $row = auditpol.exe /get /subcategory:$Subcategory /r | Where-Object { $_ } | ConvertFrom-Csv
    if ($LASTEXITCODE -ne 0 -or -not $row) { throw 'auditpol could not read the audit policy.' }
    $value = $row.'Inclusion Setting'
    [pscustomobject]@{ Name = 'Audit Policy Change'; Value = $value; Compliant = $value -match $Need }
}

function Set-AuditFlag ([string]$Flag, [bool]$On) {
    $state = if ($On) { 'enable' } else { 'disable' }
    auditpol.exe /set /subcategory:$Subcategory "/$($Flag.ToLower()):$state" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed with exit code $LASTEXITCODE" }
}

# Only the Failure flag is touched, so other auditing stays as it is.
function Set-Fix { Set-AuditFlag $Need $true }

function Restore-Original ($Saved) { Set-AuditFlag $Need ($Saved.Value -match $Need) }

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
