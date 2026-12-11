"""Compile the reviewed subset of the pinned SigmaHQ Windows corpus. Build time only."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path

import yaml

REV = "9688134317a26242bf6e3a1a047e2a4451fcd648"
DIGEST = "56819adf963aa3617eaa00a89241ab101de76fa4b0fce45de7202722dd7cabae"
LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License/blob/bcbdc605172d00390572cd774ba395ec9e975dfc/LICENSE.Detection.Rules.md"
SOURCE = f"https://github.com/SigmaHQ/sigma/blob/{REV}/rules/windows/"

# One adjudicated tactic per physical event. Include only behaviors whose Windows
# event semantics can be checked independently of a tool or exercise identifier.
# Each key also selects a narrower, tested event-semantic guard in the consumer.
CHOICES = {
    "proc_access_win_lsass_dump_comsvcs_dll": ("lsass-access", "TA0006"),
    "proc_creation_win_bcdedit_boot_conf_tamper": ("recovery-setting", "TA0040"),
    "proc_creation_win_logman_disable_eventlog": ("trace-session", "TA0112"),
    "proc_creation_win_mstsc_rdp_hijack_shadowing": ("rdp-control", "TA0008"),
    "registry_set_devdrv_disallow_antivirus_filter": ("antivirus-filter", "TA0112"),
    "registry_set_dsrm_tampering": ("dsrm-logon", "TA0003"),
    "registry_set_evtx_file_key_tamper": ("eventlog-path", "TA0112"),
    "registry_set_hide_scheduled_task_via_index_tamper": ("hidden-task", "TA0112"),
    "registry_set_netsh_help_dll_persistence_susp_location": ("netsh-helper", "TA0003"),
    "registry_set_powershell_logging_disabled": ("powershell-audit", "TA0112"),
    "posh_ps_susp_win32_shadowcopy_deletion": ("shadow-script", "TA0040"),
    "file_event_win_ntds_dit_uncommon_process": ("directory-db", "TA0006"),
    "file_event_win_taskmgr_lsass_dump": ("lsass-file", "TA0006"),
    "win_security_disable_event_auditing_critical": ("audit-state", "TA0112"),
}
FIELDS = {
    "image",
    "sourceimage",
    "targetimage",
    "calltrace",
    "commandline",
    "originalfilename",
    "targetobject",
    "details",
    "scriptblocktext",
    "targetfilename",
    "eventid",
    "subcategoryguid",
    "auditpolicychanges",
}


def selection(group):
    alternatives = group if isinstance(group, list) else [group]
    clauses = []
    for alternative in alternatives:
        if not isinstance(alternative, dict):
            raise TypeError("Unbound keyword, unsupported")
        tests = []
        for spec, value in alternative.items():
            field, *mods = spec.lower().split("|")
            if field not in FIELDS or mods not in (
                [],
                ["contains"],
                ["endswith"],
                ["startswith"],
                ["contains", "all"],
            ):
                raise ValueError(f"Unsupported field or modifiers: {spec}")
            values = value if isinstance(value, list) else [value]
            if not values or any(
                type(v) not in (str, int) or not str(v) or any(c in str(v) for c in "*?") or "\\\\" in str(v)
                for v in values
            ):
                raise ValueError("Unsupported null, empty, wildcard or escaped value")
            tests.append(
                [field, mods[0] if mods else "equals", "all" in mods, [str(v).casefold() for v in values]]
            )
        clauses.append(tests)
    return clauses


def condition(text, names):
    """Only the AND clauses and explicitly quantified selector patterns we use."""
    compiled = []
    for token in text.split(" and "):
        negative = token.startswith("not ")
        token = token.removeprefix("not ")
        if token in names:
            compiled.append([negative, False, [names.index(token)]])
            continue
        match = re.fullmatch(r"(all|1) of ([a-z0-9_]+)\*", token)
        if not match or not (ids := [i for i, n in enumerate(names) if n.startswith(match[2])]):
            raise ValueError(f"Unsupported condition: {text}")
        compiled.append([negative, match[1] == "all", ids])
    return compiled


def build(archive, output):
    with archive.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != DIGEST:
            raise ValueError("SigmaHQ archive differs from pinned revision")
    rules = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            path = member.name.removeprefix(f"sigma-{REV}/rules/windows/")
            stem = Path(path).stem
            if member.name == path or not member.isfile() or stem not in CHOICES:
                continue
            content = tar.extractfile(member).read()
            r = yaml.safe_load(content)
            category = r["logsource"]
            if (
                category.get("product") != "windows"
                or r["status"] not in {"test", "stable"}
                or r["level"] not in {"high", "critical"}
            ):
                raise ValueError(path)
            det = dict(r["detection"])
            cond = det.pop("condition")
            name, tactic = CHOICES[stem]
            rules[name] = {
                "key": name,
                "tactic": tactic,
                "category": category.get("category") or category["service"],
                "id": r["id"],
                "title": r["title"],
                "author": r["author"],
                "url": SOURCE + path,
                "source_sha256": hashlib.sha256(content).hexdigest(),
                "status": r["status"],
                "level": r["level"],
                "groups": [selection(group) for group in det.values()],
                "condition": condition(cond, list(det)),
            }
    if len(rules) != len(CHOICES):
        raise ValueError("Incomplete rule corpus")
    result = {
        "license": "Detection Rule License 1.1",
        "license_url": LICENSE_URL,
        "spec_revision": "ba9251aa834b11a70dbf80836b453dba99c5159e",
        "revision": REV,
        "adaptation": "Compiled literal selections and exclusions; local semantic gates narrow matches.",
        "rules": [rules[k] for k in sorted(rules)],
    }
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    build(args.archive, args.output)
