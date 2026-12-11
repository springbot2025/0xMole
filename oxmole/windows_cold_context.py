"""Corroborate unusual Windows launches from existing endpoint observations."""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .event import _pid, _timestamp

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


_SHELLS = frozenset({"cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe"})
_USER_WRITABLE = re.compile(
    r"^[a-z]:\\(?:users\\(?!default\\)[^\\]+\\(?:desktop|downloads|appdata\\(?:local|roaming))"
    r"|windows\\temp|temp)\\[^\r\n]+\.exe$"
)
_SETUP_PURPOSE = re.compile(r"\b(?:install(?:er|ation)?|uninstall(?:er)?|setup|update(?:r)?)\b")
_QUERY_METADATA = re.compile(r"\b(?:inventory|enumerat(?:ion|or|e)|discovery|inspection|audit)\b")
_QUERY_SCOPE = re.compile(
    r"(?:^|\s)(?:--?|/)(?:group|scope|category|collect)(?:[=:]|\s+)[\"']?"
    r"(?:user|account|system|host|network|browser|registry|profile)(?:\b|$)"
)
_GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


@dataclass(frozen=True, slots=True)
class ColdWindowsFact:
    role: str
    image: str = ""
    pid: str = ""
    guid: str = ""
    logon: str = ""
    native_start: float | None = None
    command: str = ""
    metadata: str = ""
    purpose: str = ""
    signature: str = ""
    elevated: bool = False
    installer: bool = False
    returned: bool = False
    outcome: str = ""
    request_session: str = ""
    status: str = ""


def _path(value: str) -> str:
    return value.strip().casefold().replace("/", "\\").removeprefix("\\??\\").removeprefix("\\\\?\\")


def _guid(value: str) -> str:
    value = value.strip("{}")
    return value if _GUID.fullmatch(value) and value.strip("0-") else ""


def _logon(fields: dict[str, str]) -> str:
    for field in ("logonid", "targetlogonid", "subjectlogonid"):
        value = fields.get(field, "")
        try:
            number = int(value, 16 if value.startswith("0x") else 10) if len(value) <= 18 else 0
        except ValueError:
            continue
        if number > 0 and number not in {0x3e4, 0x3e5, 0x3e7}:
            return str(number)
    return ""


def _pe_label(value: str) -> str:
    return " ".join("".join(char if char.isprintable() else " " for char in value[:90]).split())


def _security_success(fields: dict[str, str]) -> bool:
    keywords = fields.get("keywords", "")
    try:
        mask = int(keywords, 16 if keywords.startswith("0x") else 10) if len(keywords) <= 18 else 0
    except ValueError:
        return False
    return bool(mask & 0x0020000000000000 and not mask & 0x0010000000000000)


def _uint(value: str, bits: int = 32) -> int | None:
    if not re.fullmatch(r"0x[0-9a-f]{1,16}|[0-9]{1,20}", value):
        return None
    number = int(value, 16 if value.startswith("0x") else 10)
    return number if number < 1 << bits else None


def _credential_request(event: Event, review_context: bool) -> ColdWindowsFact | None:
    fields = event.fields
    if fields.get("provider") != "microsoft-windows-security-auditing" or fields.get("channel") != "security":
        return None
    code = _uint(fields.get("returncode", ""))
    count = _uint(fields.get("countofcredentialsreturned", ""))
    if code is None and not (fields.get("readoperation") or fields.get("clientprocessid")):
        return None
    manager = event.event_id == "5379"
    role = "credential-manager-read" if manager else "vault-item-read"
    success = code == 0 and _security_success(fields)
    returned = success and (not manager or count is not None and count > 0)
    pid = _pid(fields.get("clientprocessid", ""))
    logon = _logon(fields)
    stamp = _timestamp(fields.get("processcreationtime", ""))
    if not review_context and not (returned and pid and logon and stamp is not None):
        return None
    outcome = status = ""
    if review_context:
        if code not in {None, 0}:
            status = "failed"
            outcome = f"Request failed (return code {code})."
            if manager and count is not None:
                outcome += f" Reported entry count: {count}."
        elif not success:
            status = "unknown"
            outcome = "Request recorded; outcome unverified."
        elif manager and count is not None:
            status = "nonempty" if count else "empty"
            outcome = f"Request succeeded; {count} credential entries returned."
        else:
            status = "count-unreported"
            outcome = "Request succeeded; number of returned entries unreported."
    session = _uint(fields.get("subjectlogonid", ""), 64)
    return ColdWindowsFact(role, pid=pid, logon=logon, native_start=stamp, returned=returned,
                           outcome=outcome, request_session=str(session) if session else "", status=status)


def windows_cold_fact(event: Event, *, review_context: bool = False) -> ColdWindowsFact | None:
    """Extract only the records needed to evaluate a shell-launched executable."""
    if (event.source != "windows" or not event.host or event.timestamp is None or
            event.event_id not in {"1", "7", "11", "4688", "5379", "5382"}):
        return None
    fields = event.fields
    provider = fields.get("provider", "")
    channel = fields.get("channel", "")
    sysmon = "sysmon" in provider or "sysmon" in channel
    security = "security-auditing" in provider or channel == "security"
    if event.event_id in {"5379", "5382"}:
        return _credential_request(event, review_context)
    if sysmon and event.event_id == "11":
        target = _path(event.target)
        if _USER_WRITABLE.fullmatch(target) and event.image and _path(event.image) != target:
            return ColdWindowsFact("artifact-staged", image=target)
        return None
    image = _path(event.image)
    if not _USER_WRITABLE.fullmatch(image):
        return None
    guid = _guid(event.process_guid)
    if sysmon and event.event_id == "7":
        if not guid or image != _path(fields.get("imageloaded", "")):
            return None
        signed = fields.get("signed")
        state = fields.get("signaturestatus")
        if signed == "true" and state == "valid":
            status = "valid"
        elif signed == "false":
            status = "unsigned"
        else:
            return None
        return ColdWindowsFact("self-image", image=image, guid=guid, signature=status)
    if not (sysmon and event.event_id == "1" or security and event.event_id == "4688"):
        return None
    parent = _path(event.parent).rsplit("\\", 1)[-1]
    if parent not in _SHELLS or not event.pid:
        return None
    command = event.command.strip()
    logon = _logon(fields)
    if event.event_id == "4688":
        return ColdWindowsFact("launch-mirror", image=image, pid=event.pid, logon=logon, command=command)
    if not guid:
        return None
    name = _pe_label(fields.get("originalfilename", ""))
    description = _pe_label(fields.get("description", "") or fields.get("product", ""))
    metadata = " ".join(text for text in (
        f"PE original name: {name}" if name and name != "-" else "",
        f"PE description: {description}" if description and description != "-" else "",
    ) if text)
    query_scope = bool(_QUERY_SCOPE.search(command))
    purpose = ("Arguments name a user/system inventory scope." if query_scope else
               "PE metadata describes an inventory or enumeration purpose." if _QUERY_METADATA.search(metadata) else "")
    native = _timestamp(fields.get("utctime", ""))
    if native is None:
        native = event.timestamp
    return ColdWindowsFact(
        "launch", image=image, pid=event.pid, guid=guid, logon=logon, native_start=native,
        command=command, metadata=metadata, purpose=purpose,
        elevated=fields.get("integritylevel") in {"high", "system"},
        installer=bool(_SETUP_PURPOSE.search(metadata)),
    )


def _clock(entry: tuple[Observation, ColdWindowsFact]) -> float:
    return entry[0].timestamp


def _between(group: list[tuple[Observation, ColdWindowsFact]], first: float,
             last: float) -> list[tuple[Observation, ColdWindowsFact]]:
    start = bisect_left(group, first, key=_clock)
    end = bisect_right(group, last, key=_clock)
    return group[start:end] if end - start <= 48 else []


def _mark(row: Observation, group: tuple[str, ...], role: str, observation: str, *,
          link_guid: bool = True) -> None:
    row.review_group = group
    row.review_role = role
    row.review_note = observation[:300]
    if link_guid:
        key = ("guid", row.host, group[2])
        row.review_keys = tuple(dict.fromkeys((*row.review_keys, key)))


def _screen_requests(records: list[tuple[Observation, ColdWindowsFact]]) -> None:
    sessions = defaultdict(list)
    unique = {}
    for row, fact in records:
        if row.review_group:
            continue
        host = row.host_identity or row.host
        # An indexed copy of the same native record is one observation. Conflicting
        # copies cannot supply a reliable outcome for the model.
        native = row.windows_event or (host, row.timestamp, fact)
        if native in unique and unique[native][1] != fact:
            unique[native] = (None, None)
        elif native not in unique or (unique[native][0] and row.ident < unique[native][0].ident):
            unique[native] = (row, fact)
    for row, fact in unique.values():
        if row is None:
            continue
        host = row.host_identity or row.host
        scope = fact.request_session or (f"{fact.pid}/{fact.native_start}" if fact.pid and fact.native_start is not None
                                         else row.ident)
        sessions[host, scope].append((row, fact))
    for (host, scope), entries in sessions.items():
        windows = []
        for row, fact in sorted(entries, key=lambda item: (item[0].timestamp, item[0].ident)):
            if not windows or row.timestamp - windows[-1][0] > 900:
                windows.append((row.timestamp, {}))
            # Show contrasting outcomes before a run of similar operations.
            family = fact.role, fact.status
            examples = windows[-1][1].setdefault(family, [])
            if len(examples) < 8:
                examples.append((row, fact))
        for first, families in sorted(windows, key=lambda item: (-len(item[1]), item[0]))[:2]:
            group = ("windows-credential-review", host, scope, str(first))
            ordered = (examples[k] for k in range(8) for examples in families.values() if k < len(examples))
            for _, (row, fact) in zip(range(8), ordered):
                row.review_group = group
                row.review_role = "windows-credential-review"
                action = "Credential Manager read request" if fact.role == "credential-manager-read" else "Windows Vault item read request"
                row.review_activity = (action, fact.outcome)
                row.review_note = (f"Client PID {fact.pid or 'unreported'}. {fact.outcome} "
                                   "No independently matched initiating executable. Plaintext and malicious intent unverified.")
                row.review_signals.append(("", 62, "observed-windows-credential-request"))


def refine_windows_cold(records: list[tuple[Observation, ColdWindowsFact]], *,
                        review_context: bool = False) -> None:
    """Build review groups and promote only strong independently confirmed access."""
    launches = []
    by_signature: dict[tuple, list[tuple[Observation, ColdWindowsFact]]] = defaultdict(list)
    by_artifact: dict[tuple, list[tuple[Observation, ColdWindowsFact]]] = defaultdict(list)
    by_client: dict[tuple, list[tuple[Observation, ColdWindowsFact]]] = defaultdict(list)
    by_mirror: dict[tuple, list[tuple[Observation, ColdWindowsFact]]] = defaultdict(list)
    requests = []
    activity_counts: Counter = Counter()
    for row, fact in records:
        if row.timestamp is None:
            continue
        host = row.host_identity or row.host
        if fact.role == "launch":
            launches.append((row, fact))
            activity_counts[host, fact.image] += 1
        elif fact.role == "self-image":
            by_signature[host, fact.guid, fact.image].append((row, fact))
        elif fact.role == "artifact-staged":
            by_artifact[host, fact.image].append((row, fact))
        elif fact.role == "launch-mirror":
            by_mirror[host, fact.pid, fact.image, fact.logon, fact.command].append((row, fact))
        else:
            if fact.returned and fact.pid and fact.logon and fact.native_start is not None:
                by_client[host, fact.pid, fact.logon].append((row, fact))
            if review_context and fact.outcome:
                requests.append((row, fact))
    for index in (by_signature, by_artifact, by_client, by_mirror):
        for group in index.values():
            group.sort(key=_clock)

    for launch, fact in launches:
        host = launch.host_identity or launch.host
        signatures = _between(by_signature.get((host, fact.guid, fact.image), []),
                              launch.timestamp - 1, launch.timestamp + 30)
        if any(metadata.signature == "valid" for _, metadata in signatures):
            continue
        unsigned = next((row for row, metadata in signatures if metadata.signature == "unsigned"), None)
        staged = _between(by_artifact.get((host, fact.image), []),
                          launch.timestamp - 300, launch.timestamp + 1)
        accesses = _between(by_client.get((host, fact.pid, fact.logon), []),
                            launch.timestamp - 0.05, launch.timestamp + 5) if fact.logon else []
        audit_pairs: dict[float, dict[str, Observation]] = defaultdict(dict)
        for row, metadata in accesses:
            if metadata.native_start is not None:
                audit_pairs[metadata.native_start].setdefault(metadata.role, row)
        both = [(stamp, peers) for stamp, peers in audit_pairs.items()
                if len({row.windows_event or row.ident for row in peers.values()}) == 2]
        paired = both[0] if len(both) == 1 else None
        mirrors = _between(by_mirror.get((host, fact.pid, fact.image, fact.logon, fact.command), []),
                           launch.timestamp - 1, launch.timestamp + 1) if fact.command and fact.logon else []
        mirror = min(mirrors, key=lambda pair: abs(pair[0].timestamp - launch.timestamp))[0] if mirrors else None
        proven = (paired and fact.native_start is not None and abs(paired[0] - fact.native_start) < 0.5
                  and unsigned is not None and fact.elevated and not fact.installer)
        if proven:
            reason = "exact-unsigned-elevated-process-read-credential-stores"
            launch.corroborated_signals.append(("TA0006", 91, reason))
            if mirror is not None:
                mirror.corroborated_signals.append(("TA0006", 87, reason))
        if not review_context or fact.installer or activity_counts[host, fact.image] > 3:
            continue
        if not ((fact.purpose and (unsigned is not None or staged or paired)) or
                unsigned is not None and (paired or fact.elevated and staged)):
            continue
        group = ("cold-windows-process", host, fact.guid)
        context = " ".join(text for text in (fact.metadata, fact.purpose) if text)
        _mark(launch, group, "launch", context)
        confidence = 72 if paired and unsigned is not None else 63
        launch.review_signals.append(("", confidence, "cold-shell-launched-executable"))
        if mirror is not None:
            _mark(mirror, group, "launch-mirror", "The same process creation is recorded by Windows Security.")
        if unsigned is not None:
            _mark(unsigned, group, "self-image-signature", "Sysmon recorded this exact process image as unsigned.")
        if staged:
            _mark(staged[-1][0], group, "artifact-staged",
                  "An independent earlier record shows this executable path being written.", link_guid=False)
        if paired:
            description = ("Host, PID and logon match. The independent successful credential events "
                           "report the same client creation timestamp.")
            if fact.native_start is None or abs(paired[0] - fact.native_start) >= 0.5:
                description += " The launch and audit creation clocks differ."
            for role, row in paired[1].items():
                action = ("Credential Manager returned stored credential entries."
                          if role == "credential-manager-read" else "A Windows Vault item read succeeded.")
                _mark(row, group, role, f"{action} {description}")
    if requests:
        _screen_requests(requests)
