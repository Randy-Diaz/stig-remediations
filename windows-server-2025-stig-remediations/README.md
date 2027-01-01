# Windows Server 2025 STIG Remediations

PowerShell scripts that fix 10 failed DISA STIG checks on my Windows Server 2025 lab server.

| STIG ID | CAT | Fix | Before | After |
|---|:---:|---|:---:|:---:|
| [WN25-CC-000430](scripts/WN25-CC-000430.ps1) | I | Stops installers from always running with admin rights | Fail | Pass |
| [WN25-SO-000230](scripts/WN25-SO-000230.ps1) | I | Blocks anonymous listing of accounts and shares | Fail | Pass |
| [WN25-CC-000500](scripts/WN25-CC-000500.ps1) | I | Turns off Basic authentication for WinRM | Fail | Pass |
| [WN25-SH-000040](scripts/WN25-SH-000040.ps1) | I | Blocks blank passwords over SSH | Fail | Pass |
| [WN25-CC-000460](scripts/WN25-CC-000460.ps1) | II | Turns on PowerShell script block logging | Fail | Pass |
| [WN25-CC-000090](scripts/WN25-CC-000090.ps1) | II | Adds command lines to process events | Fail | Pass |
| [WN25-AU-000270](scripts/WN25-AU-000270.ps1) | II | Logs failed audit policy changes | Fail | Pass |
| [WN25-MS-000060](scripts/WN25-MS-000060.ps1) | II | Limits remote account lookups to administrators | Fail | Pass |
| [WN25-UR-000040](scripts/WN25-UR-000040.ps1) | II | Limits backup rights to administrators | Fail | Pass |
| [WN25-AC-000020](scripts/WN25-AC-000020.ps1) | II | Locks an account after three bad passwords | Fail | Pass |

Before is from a Tenable STIG scan. After is from the script's own check. A rescan is pending.

## Usage

Take a snapshot, then run PowerShell as Administrator.

```powershell
.\Invoke-FeaturedFixes.ps1                     # apply all 10
.\scripts\WN25-CC-000430.ps1                   # apply one
.\scripts\WN25-CC-000430.ps1 -Check            # check only
.\scripts\WN25-CC-000430.ps1 -Rollback         # undo
```

`WN25-AC-000020` locks an account after three bad passwords, so limit SSH and RDP access first.
