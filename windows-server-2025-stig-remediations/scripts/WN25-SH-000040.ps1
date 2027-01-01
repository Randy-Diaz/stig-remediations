<#
.SYNOPSIS
    Windows Server 2025 OpenSSH must not allow blank passwords.

.DESCRIPTION
    Difficulty: Medium. Restarts SSH. Run it from Remote Desktop, not an SSH session.

    The script checks the setting, saves the original value, applies the fix, and
    checks it again. Running it twice is safe.

.PARAMETER Check
    Report pass or fail without changing anything.

.PARAMETER Rollback
    Put back the value that was saved before the fix.

.EXAMPLE
    PS C:\> .\WN25-SH-000040.ps1 -Check

.EXAMPLE
    PS C:\> .\WN25-SH-000040.ps1

.EXAMPLE
    PS C:\> .\WN25-SH-000040.ps1 -Rollback

.NOTES
    Author          : Randy Diaz
    GitHub          : https://github.com/Randy-Diaz
    LinkedIn        : https://www.linkedin.com/in/randy-r-diaz/
    STIG-ID         : WN25-SH-000040
    Vulnerability ID: V-285316
    Severity        : CAT I
    Benchmark       : Microsoft Windows Server 2025 STIG V1R4
    Documentation   : https://www.cyber.mil/stigs/downloads/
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
$StigId     = 'WN25-SH-000040'
$BackupFile = "$env:SystemRoot\Logs\STIG-Backup\$StigId.json"

$Config  = "$env:ProgramData\ssh\sshd_config"
$Sshd    = "$env:SystemRoot\System32\OpenSSH\sshd.exe"
$Keyword = 'PermitEmptyPasswords'
$Target  = 'no'

# Settings below the first Match line only apply to some users, so only the
# lines above it count.
function Get-GlobalEnd ([string[]]$Lines) {
    for ($i = 0; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match '^\s*Match\s') { return $i } }
    return $Lines.Count
}

function Get-Current {
    $lines = @(Get-Content -LiteralPath $Config)
    $value = $null
    for ($i = 0; $i -lt (Get-GlobalEnd $lines); $i++) {
        if ($lines[$i] -match "^\s*$Keyword\s+(.+?)\s*$") { $value = $Matches[1]; break }
    }
    [pscustomobject]@{ Name = $Keyword; Value = $value; Compliant = $value -eq $Target }
}

function Set-SshValue ([string]$Value) {
    $lines  = @(Get-Content -LiteralPath $Config)
    $end    = Get-GlobalEnd $lines
    $above  = @($lines | Select-Object -First $end | Where-Object { $_ -notmatch "^\s*$Keyword\s" })
    $below  = @($lines | Select-Object -Skip $end)
    if ($Value) { $above += "$Keyword $Value" }
    $new = [string[]]($above + $below)

    # Test a copy first, so a bad file never stops SSH from starting.
    $test = "$Config.stigtest"
    try {
        [IO.File]::WriteAllLines($test, $new)
        & $Sshd -t -f $test
        if ($LASTEXITCODE -ne 0) { throw 'sshd rejected the new configuration. Nothing was changed.' }
    }
    finally { Remove-Item -LiteralPath $test -ErrorAction SilentlyContinue }

    [IO.File]::WriteAllLines($Config, $new)
    if ((Get-Service sshd).Status -eq 'Running') { Restart-Service sshd }
}

function Set-Fix {
    Set-SshValue $Target
}

function Restore-Original ($Saved) { Set-SshValue $Saved.Value }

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
