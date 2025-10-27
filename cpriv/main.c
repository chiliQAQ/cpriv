#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define ANSI_COLOR_RED    "\x1b[31m"
#define ANSI_COLOR_YELLOW "\x1b[33m"
#define ANSI_COLOR_RESET  "\x1b[0m"

typedef struct {
    const char* name;
    int enabled_or_present;
    const char* exploit_hint;
    const char* color_code;
    int check_only_if_enabled;
} PrivilegeInfo;

PrivilegeInfo privileges[] = {
    {"SeImpersonatePrivilege",         0, "Token Impersonation: Use tools like RottenPotatoNG, JuicyPotato, PrintSpoofer, or RogueWinRM to escalate to SYSTEM.", ANSI_COLOR_RED, 1},
    {"SeAssignPrimaryTokenPrivilege",  0, "Token Impersonation: Use tools like RottenPotatoNG, JuicyPotato, PrintSpoofer, or RogueWinRM to escalate to SYSTEM.", ANSI_COLOR_RED, 1},
    {"SeTcbPrivilege",                 0, "Act as OS: Highly privileged; allows arbitrary token impersonation and direct SYSTEM-level actions. Equivalent to SYSTEM.", ANSI_COLOR_RED, 1},
    {"SeBackupPrivilege",              0, "Arbitrary File Read: Read sensitive system files (e.g., SAM, SYSTEM registry hives) to extract password hashes. Requires specific tools.\n   https://github.com/k4sth4/SeBackupPrivilege", ANSI_COLOR_RED, 1},
    {"SeRestorePrivilege",             0, "Arbitrary File Write: Overwrite critical system files (e.g., DLL hijacking, Sticky Keys) for backdoor access. Highly dangerous.\n    https://github.com/gtworek/PSBits/blob/master/Misc/EnableSeRestorePrivilege.ps1", ANSI_COLOR_RED, 0}, // Special case: flag if merely present
    {"SeCreateTokenPrivilege",         0, "Create Token: Create new access tokens. Can be combined with other privileges for impersonation or session hijacking.", ANSI_COLOR_RED, 1},
    {"SeLoadDriverPrivilege",          0, "Load Drivers: Load unsigned/malicious kernel drivers for full kernel control and SYSTEM access. Highly dangerous.", ANSI_COLOR_RED, 1},
    {"SeTakeOwnershipPrivilege",       0, "Take Ownership: Take control of critical files/folders, then modify ACLs to gain full access.", ANSI_COLOR_RED, 1},
    {"SeDebugPrivilege",               0, "Process Debugging: Attach to any process (including LSASS) to dump credentials (Mimikatz) or inject code. Highly dangerous.", ANSI_COLOR_RED, 1},
    {"SeManageVolumePrivilege",        0, "Volume Management: Interact with raw disk, mount/dismount volumes, potentially alter file systems for code execution. Can sometimes be enabled if present, even if disabled by default.\n    https://hackfa.st/Offensive-Security/Windows-Environment/Privilege-Escalation/Token-Impersonation/SeManageVolumePrivilege/", ANSI_COLOR_RED, 0},


    {"SeSystemEnvironmentPrivilege",   0, "System Environment: Modify system environment variables (e.g., PATH for DLL hijacking) or firmware settings.", ANSI_COLOR_YELLOW, 1},
    {"SeChangeNotifyPrivilege",        0, "Bypass Traverse Check: Can be abused with symbolic links (NTFS junctions) to access restricted directory paths.", ANSI_COLOR_YELLOW, 1},
    {"SeCreateGlobalPrivilege",        0, "Global Objects: Create global objects; sometimes associated with service accounts, leverage for IPC attacks or resource exhaustion.", ANSI_COLOR_YELLOW, 1},
    {"SeIncreaseQuotaPrivilege",       0, "Increase Quotas: Increase process quotas; potentially combined with other attacks or for resource exhaustion (DoS).", ANSI_COLOR_YELLOW, 1},
    {"SeShutdownPrivilege",            0, "Shutdown System: Shut down or restart the system. Useful for Denial of Service or forcing reboots into recovery modes.", ANSI_COLOR_YELLOW, 1},
    {"SeSecurityPrivilege",            0, "Manage Security Log: Manage auditing and security log. Useful for covering tracks or information gathering.", ANSI_COLOR_YELLOW, 1}
};

#define NUM_PRIVILEGES (sizeof(privileges) / sizeof(PrivilegeInfo))

void enableAnsiColors() {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD dwMode = 0;
    if (!GetConsoleMode(hOut, &dwMode)) {
        return;
    }
    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    if (!SetConsoleMode(hOut, dwMode)) {
        return;
    }
}

int main() {
    FILE* fp;
    char buffer[2048];
    int vulnerability_found_red = 0;
    int vulnerability_found_yellow = 0;

    enableAnsiColors();
    printf("       _.   _   __  o, _\n");
    printf("      (__  /_)_/ (_<_\\/ \n");
    printf("          /             \n");
    printf("         '    \n");
    printf("Initiating vulnerability scan: Checking for %d key Windows privileges...\n\n", NUM_PRIVILEGES);

    fp = _popen("whoami /priv", "r");
    if (fp == NULL) {
        perror("Failed to execute 'whoami /priv'");
        return 1;
    }

    printf("--- Raw Output of 'whoami /priv' (for your inspection) ---\n");

    while (fgets(buffer, sizeof(buffer), fp) != NULL) {
        printf("%s", buffer);

        for (int i = 0; i < NUM_PRIVILEGES; i++) {
            if (privileges[i].check_only_if_enabled) {
                if (strstr(buffer, privileges[i].name) != NULL && strstr(buffer, "Enabled") != NULL) {
                    privileges[i].enabled_or_present = 1;
                }
            }
            else {
                if (strstr(buffer, privileges[i].name) != NULL) {
                    privileges[i].enabled_or_present = 1;
                }
            }
        }
    }

    _pclose(fp);

    printf("------------------------------------------------------------\n\n");
    printf("--- Vulnerability Analysis ---\n");

    for (int i = 0; i < NUM_PRIVILEGES; i++) {
        if (privileges[i].enabled_or_present) {

            if (strcmp(privileges[i].color_code, ANSI_COLOR_RED) == 0) {
                vulnerability_found_red = 1;
                printf("%s!!! CRITICAL VULNERABILITY: %s !!!\n%s", privileges[i].color_code, privileges[i].name, ANSI_COLOR_RESET);
            }
            else {
                vulnerability_found_yellow = 1;
                printf("%s!!! POTENTIAL VULNERABILITY: %s !!!\n%s", privileges[i].color_code, privileges[i].name, ANSI_COLOR_RESET);
            }
            printf("%s  Exploitation Hint: %s\n%s", privileges[i].color_code, privileges[i].exploit_hint, ANSI_COLOR_RESET);
            printf("\n");
        }
    }

    if (!vulnerability_found_red && !vulnerability_found_yellow) {
        printf("No direct privilege escalation vulnerabilities detected based on the scanned privileges.\n");
        printf("  (Note: This check is specific to a set of common privileges and does not rule out other forms of privilege escalation or other vulnerabilities.)\n");
    }
    else {

        if (vulnerability_found_red && vulnerability_found_yellow) {
            printf("    Hack happy.\n   Exploit reference https://book.hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/access-tokens.html");
        }
    }

    return 0;
}
