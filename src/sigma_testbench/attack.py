"""Names for the MITRE ATT&CK techniques used by the bundled rules.

A small local table keeps the tool offline. Techniques that are not listed
are still reported, just without a name.
"""

TECHNIQUE_NAMES = {
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1027": "Obfuscated Files or Information",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1070.003": "Indicator Removal: Clear Command History",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1105": "Ingress Tool Transfer",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1204.002": "User Execution: Malicious File",
    "T1490": "Inhibit System Recovery",
}

TACTICS = {
    "reconnaissance", "resource_development", "initial_access", "execution",
    "persistence", "privilege_escalation", "defense_evasion", "credential_access",
    "discovery", "lateral_movement", "collection", "command_and_control",
    "exfiltration", "impact",
}


def technique_name(technique_id: str) -> str:
    return TECHNIQUE_NAMES.get(technique_id, "")
