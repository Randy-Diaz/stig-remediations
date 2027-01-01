<#
.SYNOPSIS
    Windows Server 2025 must restrict remote calls to the Security Account Manager (SAM)
    to Administrators on domain-joined member servers and stand-alone or nondomain-
    joined systems.

.DESCRIPTION
    Difficulty: Medium. Only administrators can list accounts remotely.

    The script checks the setting, saves the original value, applies the fix, and
    checks it again. Running it twice is safe.

.PARAMETER Check
    Report pass or fail without changing anything.

.PARAMETER Rollback
    Put back the value that was saved before the fix.

.EXAMPLE
    PS C:\> .\WN25-MS-000060.ps1 -Check

.EXAMPLE
    PS C:\> .\WN25-MS-000060.ps1

.EXAMPLE
    PS C:\> .\WN25-MS-000060.ps1 -Rollback

.NOTES
    Author          : Randy Diaz
    GitHub          : https://github.com/Randy-Diaz
    LinkedIn        : https://www.linkedin.com/in/randy-r-diaz/
    STIG-ID         : WN25-MS-000060
    Vulnerability ID: V-278182
    Severity        : CAT II
    Benchmark       : Microsoft Windows Server 2025 STIG V1R4
    Documentation   : https://stigaview.com/products/winserv2025/v1r1/WN25-MS-000060/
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
$StigId     = 'WN25-MS-000060'
$BackupFile = "$env:SystemRoot\Logs\STIG-Backup\$StigId.json"

$Settings = @(
    @{
        Path  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        Name  = 'RestrictRemoteSAM'
        Type  = 'String'
        Value = 'O:BAG:BAD:(A;;RC;;;BA)'
        Test  = { $_ -eq 'O:BAG:BAD:(A;;RC;;;BA)' }
    }
)

function Get-Current {
    foreach ($s in $Settings) {
        $value = $null; $kind = $null
        if (Test-Path -LiteralPath $s.Path) {
            $key = Get-Item -LiteralPath $s.Path
            if ($key.GetValueNames() -contains $s.Name) {
                $value = $key.GetValue($s.Name)
                $kind  = [string]$key.GetValueKind($s.Name)
            }
        }
        [pscustomobject]@{
            Path      = $s.Path
            Name      = $s.Name
            Value     = $value
            Kind      = $kind
            Compliant = ($null -ne $value) -and ($kind -eq $s.Type) -and [bool]($value | ForEach-Object $s.Test)
        }
    }
}

function Set-Fix {
    foreach ($s in $Settings) {
        # New-Item -Force would wipe an existing key, so only create missing ones.
        if (-not (Test-Path -LiteralPath $s.Path)) { New-Item -Path $s.Path -Force | Out-Null }
        New-ItemProperty -LiteralPath $s.Path -Name $s.Name -PropertyType $s.Type -Value $s.Value -Force | Out-Null
    }
}

function Restore-Original ($Saved) {
    foreach ($s in $Saved) {
        if ($null -ne $s.Kind) {
            New-ItemProperty -LiteralPath $s.Path -Name $s.Name -PropertyType $s.Kind -Value $s.Value -Force | Out-Null
        }
        elseif (Test-Path -LiteralPath $s.Path) {
            Remove-ItemProperty -LiteralPath $s.Path -Name $s.Name -ErrorAction SilentlyContinue
        }
    }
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
