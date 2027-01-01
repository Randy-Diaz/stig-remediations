# Featured STIG fixes for Windows Server 2025
# Author: Randy Diaz  |  https://github.com/Randy-Diaz
#
# Needs no other files. Paste all of it into PowerShell (Run as Administrator),
# or save it and run it. Take a snapshot first, and use Remote Desktop, not SSH.
#
# Applies 10 STIG fixes plus the two they depend on. Original values are saved in
# C:\Windows\Logs\STIG-Backup. To undo, change 'Fix' to 'Rollback' and run it again.

& {
$Mode           = 'Fix'    # 'Check', 'Fix', or 'Rollback'
$IncludeLockout = $true    # $false leaves out the two account lockout fixes

$ErrorActionPreference = 'Stop'
$Backup = "$env:SystemRoot\Logs\STIG-Backup"
$Config = "$env:ProgramData\ssh\sshd_config"
$Sshd   = "$env:SystemRoot\System32\OpenSSH\sshd.exe"
$Audit  = '{0CCE922F-69AE-11D9-BED3-505054503030}'   # Audit Policy Change

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Warning 'Open PowerShell with Run as Administrator, then try again. Nothing was changed.'; return }

# Order matters. SO-000050 comes before AU-000270, and AC-000010 before AC-000020.
$Fixes = @(
    @{ Id = 'WN25-SO-000050'; Kind = 'Registry'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'SCENoApplyLegacyAuditPolicy'; Value = 1 }
    @{ Id = 'WN25-CC-000430'; Kind = 'Registry'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'; Name = 'AlwaysInstallElevated'; Value = 0 }
    @{ Id = 'WN25-SO-000230'; Kind = 'Registry'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RestrictAnonymous'; Value = 1 }
    @{ Id = 'WN25-CC-000500'; Kind = 'Registry'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'AllowBasic'; Value = 0 }
    @{ Id = 'WN25-CC-000460'; Kind = 'Registry'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Value = 1 }
    @{ Id = 'WN25-CC-000090'; Kind = 'Registry'; Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Value = 1 }
    @{ Id = 'WN25-AU-000270'; Kind = 'Audit';    Name = 'Audit Policy Change' }
    @{ Id = 'WN25-MS-000060'; Kind = 'Registry'; Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'RestrictRemoteSAM'; Value = 'O:BAG:BAD:(A;;RC;;;BA)' }
    @{ Id = 'WN25-UR-000040'; Kind = 'Policy';   Name = 'SeBackupPrivilege'; Value = '*S-1-5-32-544'; Area = 'USER_RIGHTS'; Section = 'Privilege Rights' }
    @{ Id = 'WN25-SH-000040'; Kind = 'Ssh';      Name = 'PermitEmptyPasswords'; Value = 'no' }
    @{ Id = 'WN25-AC-000010'; Kind = 'Policy';   Name = 'LockoutDuration'; Value = '15'; Area = 'SECURITYPOLICY'; Section = 'System Access' }
    @{ Id = 'WN25-AC-000020'; Kind = 'Policy';   Name = 'LockoutBadCount'; Value = '3'; Area = 'SECURITYPOLICY'; Section = 'System Access' }
)
if (-not $IncludeLockout)  { $Fixes = @($Fixes | Where-Object { $_.Id -notlike 'WN25-AC-*' }) }
if ($Mode -eq 'Rollback')  { [array]::Reverse($Fixes) }

function Get-SshParts {
    # Only lines above the first Match line apply to everyone.
    $lines = @(Get-Content -LiteralPath $Config)
    $end = $lines.Count
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^\s*Match\s') { $end = $i; break } }
    @{ Above = @($lines | Select-Object -First $end); Below = @($lines | Select-Object -Skip $end) }
}

function Get-Setting ($f) {
    $value = $null; $type = $null
    switch ($f.Kind) {
        'Registry' {
            if (Test-Path -LiteralPath $f.Path) {
                $key = Get-Item -LiteralPath $f.Path
                if ($key.GetValueNames() -contains $f.Name) { $value = $key.GetValue($f.Name); $type = [string]$key.GetValueKind($f.Name) }
            }
        }
        'Audit' {
            $row = auditpol.exe /get /subcategory:$Audit /r | Where-Object { $_ } | ConvertFrom-Csv
            if (-not $row) { throw 'auditpol could not read the audit policy.' }
            $value = $row.'Inclusion Setting'
        }
        'Policy' {
            $file = Join-Path $env:TEMP "stig-$([guid]::NewGuid()).inf"
            try {
                secedit.exe /export /areas $f.Area /cfg $file /quiet | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }
                $line = Get-Content -LiteralPath $file | Where-Object { $_ -match "^\s*$($f.Name)\s*=" } | Select-Object -First 1
                if ($line) { $value = ($line -split '=', 2)[1].Trim() }
            }
            finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
        }
        'Ssh' {
            $line = (Get-SshParts).Above | Where-Object { $_ -match "^\s*$($f.Name)\s+\S" } | Select-Object -First 1
            if ($line) { $value = ($line.Trim() -split '\s+', 2)[1].Trim() }
        }
    }
    @{ Value = $value; Type = $type }
}

function Test-Setting ($f, $value) {
    if ($null -eq $value)             { return $false }
    if ($f.Kind -eq 'Audit')          { return $value -match 'Failure' }
    if ($f.Name -eq 'LockoutDuration') { return [int]$value -ge 15 -or [int]$value -in 0, -1 }
    if ($f.Name -eq 'LockoutBadCount') { return [int]$value -ge 1 -and [int]$value -le 3 }
    return $value -eq $f.Value
}

function Set-Setting ($f, $value, $type) {
    switch ($f.Kind) {
        'Registry' {
            if (-not $type) { Remove-ItemProperty -LiteralPath $f.Path -Name $f.Name -ErrorAction SilentlyContinue; return }
            if (-not (Test-Path -LiteralPath $f.Path)) { New-Item -Path $f.Path -Force | Out-Null }
            New-ItemProperty -LiteralPath $f.Path -Name $f.Name -PropertyType $type -Value $value -Force | Out-Null
        }
        'Audit' {
            $state = if ($value -match 'Failure') { 'enable' } else { 'disable' }
            auditpol.exe /set /subcategory:$Audit /failure:$state | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol failed with exit code $LASTEXITCODE" }
        }
        'Policy' {
            $name = "stig-$([guid]::NewGuid())"; $inf = Join-Path $env:TEMP "$name.inf"; $db = Join-Path $env:TEMP "$name.sdb"
            try {
                @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', "[$($f.Section)]", "$($f.Name) = $value") |
                    Set-Content -LiteralPath $inf -Encoding Unicode
                secedit.exe /configure /db $db /cfg $inf /areas $f.Area /quiet | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "secedit failed with exit code $LASTEXITCODE" }
            }
            finally { Get-ChildItem -Path $env:TEMP -Filter "$name*" | Remove-Item -ErrorAction SilentlyContinue }
        }
        'Ssh' {
            $parts = Get-SshParts
            $above = @($parts.Above | Where-Object { $_ -notmatch "^\s*$($f.Name)\s" })
            if ($value) { $above += "$($f.Name) $value" }
            $new = [string[]]($above + $parts.Below)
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
    }
}

$results = foreach ($f in $Fixes) {
    $file = "$Backup\$($f.Id).json"; $before = 'ERROR'; $after = 'ERROR'; $note = ''
    try {
        $now = Get-Setting $f
        $ok = Test-Setting $f $now.Value
        $before = if ($ok) { 'PASS' } else { 'FAIL' }

        if ($Mode -eq 'Fix' -and -not $ok) {
            $go = $true
            if ($f.Id -eq 'WN25-AC-000020') {
                Write-Host 'The last fix locks an account after 3 bad passwords. If SSH or RDP is open to the internet, an attacker could lock you out.' -ForegroundColor Yellow
                $go = (Read-Host 'Apply it? (Y/N)') -match '^\s*y'
            }
            if ($go) {
                if (-not (Test-Path -LiteralPath $file)) {
                    New-Item -Path $Backup -ItemType Directory -Force | Out-Null
                    $saved = [pscustomobject]@{ Path = $f.Path; Name = $f.Name; Value = $now.Value; Kind = $now.Type }
                    ConvertTo-Json -InputObject @($saved) | Set-Content -LiteralPath $file -Encoding UTF8
                }
                $type = if ($f.Kind -ne 'Registry') { $null } elseif ($f.Value -is [string]) { 'String' } else { 'DWord' }
                $want = if ($f.Kind -eq 'Audit') { 'Failure' } else { $f.Value }
                Set-Setting $f $want $type
            }
            else { $note = 'Skipped by you' }
        }
        elseif ($Mode -eq 'Rollback') {
            if (Test-Path -LiteralPath $file) {
                $saved = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
                $saved = @($saved | ForEach-Object { $_ })[0]
                Set-Setting $f $saved.Value $saved.Kind
                Remove-Item -LiteralPath $file
            }
            else { $note = 'No backup, skipped' }
        }
        $after = if (Test-Setting $f (Get-Setting $f).Value) { 'PASS' } else { 'FAIL' }
    }
    catch { $note = "$_" }
    Write-Host "$($f.Id)  $before -> $after  $note"
    [pscustomobject]@{ 'STIG ID' = $f.Id; Setting = $f.Name; Before = $before; After = $after; Note = $note }
}

$results | Format-Table -AutoSize -Wrap | Out-Host
Write-Host "$(@($results | Where-Object After -eq 'PASS').Count) of $(@($results).Count) checks pass."
}
