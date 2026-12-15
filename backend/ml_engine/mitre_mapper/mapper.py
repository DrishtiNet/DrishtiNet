"""
[INPUT]: depends on standard library collections / typing
[OUTPUT]: provides MitreMapper with static map() and full_killchain() methods
[POS]: maps predicted threat classes and attack stages to MITRE ATT&CK enterprise techniques
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""
from __future__ import annotations

# 8 predicted classes → MITRE technique IDs (TA0043 → TA0040)
MITRE_MAP = {
    "NORMAL":            ("T1078", "TA0002", "Valid Accounts", "Low"),
    "RECONNAISSANCE":    ("T1595", "TA0043", "Network Service Scanning", "Low"),
    "INITIAL_ACCESS":    ("T1110", "TA0001", "Brute Force", "Medium"),
    "EXECUTION":         ("T1059", "TA0002", "Command and Scripting Interpreter", "High"),
    "PERSISTENCE":       ("T1543", "TA0003", "Create or Modify System Process", "High"),
    "PRIVILEGE_ESCALATION": ("T1068", "TA0004", "Exploitation for Privilege Escalation", "HIGH"),
    "DEFENSE_EVASION":   ("T1027", "TA0005", "Obfuscated Files or Information", "High"),
    "CREDENTIAL_ACCESS": ("T1110", "TA0006", "Brute Force", "High"),
    "DISCOVERY":         ("T1046", "TA0007", "Network Service Scanning", "Critical"),
    "LATERAL_MOVEMENT":  ("T1021", "TA0008", "Remote Services", "Critical"),
    "COLLECTION":        ("T1005", "TA0009", "Data from Local System", "Critical"),
    "C2":                ("T1071", "TA0011", "Application Layer Protocol", "Critical"),
    "EXFILTRATION":      ("T1041", "TA0010", "Exfiltration Over C2 Channel", "Critical"),
    "IMPACT":            ("T1486", "TA0040", "Data Encrypted for Impact", "Maximum"),
}

# Map predicted class index to name (from classifier head)
CLASS_NAMES = [
    "NORMAL", "RECONNAISSANCE", "INITIAL_ACCESS", "EXECUTION",
    "PERSISTENCE", "PRIVILEGE_ESCALATION", "LATERAL_MOVEMENT", "EXFILTRATION",
]

RISK_LEVELS = {
    "Low": 0, "Medium": 1, "High": 2, "Critical": 3, "Maximum": 4,
}


TECHNIQUE_DETAILS: dict[str, tuple[str, str, str]] = {
    "T1078": ("TA0002", "Valid Accounts", "High"),
    "T1595": ("TA0043", "Network Service Scanning", "Low"),
    "T1110": ("TA0006", "Brute Force", "High"),
    "T1059": ("TA0002", "Command and Scripting Interpreter", "High"),
    "T1543": ("TA0003", "Create or Modify System Process", "High"),
    "T1068": ("TA0004", "Exploitation for Privilege Escalation", "High"),
    "T1027": ("TA0005", "Obfuscated Files or Information", "High"),
    "T1046": ("TA0007", "Network Service Scanning", "Critical"),
    "T1021": ("TA0008", "Remote Services", "Critical"),
    "T1005": ("TA0009", "Data from Local System", "Critical"),
    "T1071": ("TA0011", "Application Layer Protocol", "Critical"),
    "T1041": ("TA0010", "Exfiltration Over C2 Channel", "Critical"),
    "T1486": ("TA0040", "Data Encrypted for Impact", "Maximum"),
}


class MitreMapper:
    """Map predicted attack class → MITRE technique + tactic."""

    @staticmethod
    def map(class_idx: int | str, probability: float = 0.0) -> dict:
        if isinstance(class_idx, str):
            k = class_idx.strip().upper()
            if k in TECHNIQUE_DETAILS:
                tactic_id, tech_name, risk = TECHNIQUE_DETAILS[k]
                return {
                    "technique_id": k,
                    "technique_name": tech_name,
                    "tactic_id": tactic_id,
                    "tactic": tactic_id,
                    "risk_level": risk,
                    "url": f"https://attack.mitre.org/techniques/{k}/",
                }
            name = k
        elif isinstance(class_idx, int) and class_idx < len(CLASS_NAMES):
            name = CLASS_NAMES[class_idx]
        else:
            name = "NORMAL"
        tech_id, tactic_id, tech_name, risk = MITRE_MAP.get(name, MITRE_MAP["NORMAL"])
        return {
            "technique_id": tech_id,
            "technique_name": tech_name,
            "tactic_id": tactic_id,
            "tactic": tactic_id,  # e.g. "TA0008"
            "risk_level": risk,
            "url": f"https://attack.mitre.org/techniques/{tech_id}/",
        }

    @staticmethod
    def full_killchain() -> list[dict]:
        """Return the full 14-tactic kill chain for visualization."""
        seen: dict[str, dict] = {}
        for name, (tid, tactic_id, tname, risk) in MITRE_MAP.items():
            if tactic_id not in seen:
                seen[tactic_id] = {"tactic_id": tactic_id, "tactic": name, "technique": tid, "name": tname, "risk": risk}
        return list(seen.values())
