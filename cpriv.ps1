$ANSI_COLOR_RED    = "`e[31m"
$ANSI_COLOR_YELLOW = "`e[33m"
$ANSI_COLOR_RESET  = "`e[0m"

$Privileges = @(
    @{ Name = "SeImpersonatePrivilege";       EnabledOrPresent = $false; ExploitHint = "Token Impersonation: Use tools like RottenPotatoNG, JuicyPotato, PrintSpoofer, or RogueWinRM to escalate to SYSTEM.";                                                                                                                                                                                              ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeAssignPrimaryTokenPrivilege"; EnabledOrPresent = $false; ExploitHint = "Token Impersonation: Use tools like RottenPotatoNG, JuicyPotato, PrintSpoofer, or RogueWinRM to escalate to SYSTEM.";                                                                                                                                                                                              ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeTcbPrivilege";               EnabledOrPresent = $false; ExploitHint = "Act as OS: Highly privileged; allows arbitrary token impersonation and direct SYSTEM-level actions. Equivalent to SYSTEM.";                                                                                                                                                                                             ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeBackupPrivilege";            EnabledOrPresent = $false; ExploitHint = "Arbitrary File Read: Read sensitive system files (e.g., SAM, SYSTEM registry hives) to extract password hashes. Requires specific tools.`n    https://github.com/k4sth4/SeBackupPrivilege";                                                                                                                           ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeRestorePrivilege";           EnabledOrPresent = $false; ExploitHint = "Arbitrary File Write: Overwrite critical system files (e.g., DLL hijacking, Sticky Keys) for backdoor access. Highly dangerous.`n    https://github.com/gtworek/PSBits/blob/master/Misc/EnableSeRestorePrivilege.ps1";                                                                                               ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $false },
    @{ Name = "SeCreateTokenPrivilege";       EnabledOrPresent = $false; ExploitHint = "Create Token: Create new access tokens. Can be combined with other privileges for impersonation or session hijacking.";                                                                                                                                                                                             ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeLoadDriverPrivilege";        EnabledOrPresent = $false; ExploitHint = "Load Drivers: Load unsigned/malicious kernel drivers for full kernel control and SYSTEM access. Highly dangerous.";                                                                                                                                                                                                     ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeTakeOwnershipPrivilege";     EnabledOrPresent = $false; ExploitHint = "Take Ownership: Take control of critical files/folders, then modify ACLs to gain full access.";                                                                                                                                                                                                                              ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeDebugPrivilege";             EnabledOrPresent = $false; ExploitHint = "Process Debugging: Attach to any process (including LSASS) to dump credentials (Mimikatz) or inject code. Highly dangerous.";                                                                                                                                                                                             ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $true },
    @{ Name = "SeManageVolumePrivilege";      EnabledOrPresent = $false; ExploitHint = "Volume Management: Interact with raw disk, mount/dismount volumes, potentially alter file systems for code execution. Can sometimes be enabled if present, even if disabled by default.`n    https://hackfa.st/Offensive-Security/Windows-Environment/Privilege-Escalation/Token-Impersonation/SeManageVolumePrivilege/"; ColorCode = $ANSI_COLOR_RED; CheckOnlyIfEnabled = $false },

    @{ Name = "SeSystemEnvironmentPrivilege"; EnabledOrPresent = $false; ExploitHint = "System Environment: Modify system environment variables (e.g., PATH for DLL hijacking) or firmware settings.";                                                                                                                                                                                                           ColorCode = $ANSI_COLOR_YELLOW; CheckOnlyIfEnabled = $true },
    @{ Name = "SeChangeNotifyPrivilege";      EnabledOrPresent = $false; ExploitHint = "Bypass Traverse Check: Can be abused with symbolic links (NTFS junctions) to access restricted directory paths.";                                                                                                                                                                                                        ColorCode = $ANSI_COLOR_YELLOW; CheckOnlyIfEnabled = $true },
    @{ Name = "SeCreateGlobalPrivilege";      EnabledOrPresent = $false; ExploitHint = "Global Objects: Create global objects; sometimes associated with service accounts, leverage for IPC attacks or resource exhaustion.";                                                                                                                                                                                      ColorCode = $ANSI_COLOR_YELLOW; CheckOnlyIfEnabled = $true },
    @{ Name = "SeIncreaseQuotaPrivilege";     EnabledOrPresent = $false; ExploitHint = "Increase Quotas: Increase process quotas; potentially combined with other attacks or for resource exhaustion (DoS).";                                                                                                                                                                                                      ColorCode = $ANSI_COLOR_YELLOW; CheckOnlyIfEnabled = $true },
    @{ Name = "SeShutdownPrivilege";          EnabledOrPresent = $false; ExploitHint = "Shutdown System: Shut down or restart the system. Useful for Denial of Service or forcing reboots into recovery modes.";                                                                                                                                                                                                  ColorCode = $ANSI_COLOR_YELLOW; CheckOnlyIfEnabled = $true },
    @{ Name = "SeSecurityPrivilege";          EnabledOrPresent = $false; ExploitHint = "Manage Security Log: Manage auditing and security log. Useful for covering tracks or information gathering.";                                                                                                                                                                                                            ColorCode = $ANSI_COLOR_YELLOW; CheckOnlyIfEnabled = $true }
)

Write-Host "       _.   _   __  o, _"
Write-Host "      (__  /_)_/ (_<_\\/ "
Write-Host "          /             "
Write-Host "         '    "

Write-Host "Initiating vulnerability scan: Checking for $($Privileges.Count) key Windows privileges...`n"

$whoamiOutput = (whoami /priv | Out-String)

Write-Host "--- Raw Output of 'whoami /priv' (for your inspection) ---`n"
Write-Host $whoamiOutput
Write-Host "------------------------------------------------------------`n"
Write-Host "--- Vulnerability Analysis ---`n"

$vulnerabilityFoundRed = $false
$vulnerabilityFoundYellow = $false

foreach ($priv in $Privileges) {
    if ($priv.CheckOnlyIfEnabled) {
        if ($whoamiOutput -like "*$($priv.Name)*Enabled*") {
            $priv.EnabledOrPresent = $true
        }
    } else {
        if ($whoamiOutput -like "*$($priv.Name)*") {
            $priv.EnabledOrPresent = $true
        }
    }
}

foreach ($priv in $Privileges) {
    if ($priv.EnabledOrPresent) {
        if ($priv.ColorCode -eq $ANSI_COLOR_RED) {
            $vulnerabilityFoundRed = $true
            Write-Host "$($priv.ColorCode)!!! CRITICAL VULNERABILITY: $($priv.Name) !!!$ANSI_COLOR_RESET"
        } else {
            $vulnerabilityFoundYellow = $true
            Write-Host "$($priv.ColorCode)!!! POTENTIAL VULNERABILITY: $($priv.Name) !!!$ANSI_COLOR_RESET"
        }
        Write-Host "$($priv.ColorCode)  Exploitation Hint: $($priv.ExploitHint)`n$ANSI_COLOR_RESET"
    }
}

if (-not $vulnerabilityFoundRed -and -not $vulnerabilityFoundYellow) {
    Write-Host "No direct privilege escalation vulnerabilities detected based on the scanned privileges."
    Write-Host "  (Note: This check is specific to a set of common privileges and does not rule out other forms of privilege escalation or other vulnerabilities.)"
}
    Write-Host "`n    Hack happy.`n   Exploit reference https://book.hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/access-tokens.html"
}
