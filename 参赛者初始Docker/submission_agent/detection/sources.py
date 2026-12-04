"""Translate Sigma hits into independent votes for candidate generation."""
from collections import defaultdict

TA_BY_TECHNIQUE_PREFIX = {  # ATT&CK tactic ids for rule tags of the form attack.txxxx
    "t1059": "TA0002", "t1204": "TA0002", "t1566": "TA0001", "t1190": "TA0001",
    "t1078": "TA0001", "t1133": "TA0001", "t1547": "TA0003", "t1543": "TA0003", "t1053": "TA0003",
    "t1546": "TA0003", "t1136": "TA0003", "t1068": "TA0004", "t1548": "TA0005",
    "t1055": "TA0005", "t1218": "TA0005", "t1562": "TA0005", "t1070": "TA0005", "t1036": "TA0005",
    "t1112": "TA0005", "t1003": "TA0006", "t1110": "TA0006", "t1098": "TA0006", "t1087": "TA0007",
    "t1018": "TA0007", "t1049": "TA0007", "t1082": "TA0007", "t1021": "TA0008", "t1020": "TA0008",
    "t1550": "TA0008", "t1570": "TA0008", "t1114": "TA0009", "t1113": "TA0009", "t1560": "TA0010",
    "t1048": "TA0010", "t1041": "TA0011", "t1071": "TA0011", "t1090": "TA0011", "t1105": "TA0011",
    "t1132": "TA0011", "t1571": "TA0011", "t1572": "TA0011",
}


def _tactic_from_tags(tags):
    for tag in tags or ():
        tag = str(tag).lower()
        if tag.startswith("attack.t"):
            for prefix, tactic in TA_BY_TECHNIQUE_PREFIX.items():
                if tag.startswith(f"attack.{prefix}"):
                    return tactic
        for tactic_name, tactic in {"execution": "TA0002", "persistence": "TA0003", "privilege_escalation": "TA0004",
                                    "defense_evasion": "TA0005", "credential_access": "TA0006", "discovery": "TA0007",
                                    "lateral_movement": "TA0008", "collection": "TA0009", "exfiltration": "TA0010",
                                    "command_and_control": "TA0011", "initial_access": "TA0001"}.items():
            if tag == f"attack.{tactic_name}":
                return tactic
    return None


def sigma_votes(hits):
    """Vote for Sigma hits; critical/high rules count as strong, medium as ordinary."""
    votes = defaultdict(list)
    for hit in hits:
        level = str(hit.get("level") or "").lower()
        if level not in ("critical", "high", "medium"):
            level = "medium" if hit.get("rule_id") else "low"
        if level == "low":
            continue
        tactic = _tactic_from_tags(hit.get("tags")) or (hit.get("tactics") or [None])[0]
        votes[hit["physical_id"]].append(("sigma", f"Sigma {level}: {hit['title']}", tactic, level))
    return votes
