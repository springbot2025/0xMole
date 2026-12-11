"""Correlate remote credential failures with a corroborating successful login."""

from __future__ import annotations

import ipaddress
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import TYPE_CHECKING
from .event import _timestamp

if TYPE_CHECKING:
    from .detection import Observation
    from .event import Event


INVALID_CREDENTIALS = {"0xc0000064", "0xc000006a", "0xc000006d"}
FAILURE_WINDOW = 6 * 60
MIN_ACCOUNTS = 5
MAX_FAILURE_EVIDENCE = 5


@dataclass(frozen=True, slots=True)
class AuthAttempt:
    host: str
    source_ip: str
    account: str
    scope: str
    timestamp: float
    success: bool
    peer_port: str = ""
    invalid_account: bool = False
    received: float | None = None


def auth_attempt(event: Event) -> AuthAttempt | None:
    if event.timestamp is None or not event.host:
        return None
    fields = event.fields
    host = event.host
    account = event.user
    source = event.src_ip
    if event.source == "windows" and event.event_id in {"4624", "4625"}:
        if (fields.get("provider") not in {None, "", "security", "microsoft-windows-security-auditing"}
                or fields.get("channel") not in {None, "", "security"}):
            return None
        scope = fields.get("logontype", "")
        if scope not in {"3", "10"}:
            return None
        success = event.event_id == "4624"
        status = fields.get("substatus", "").strip()
        if status in {"", "0", "0x0", "0x00000000", "-"}:
            status = fields.get("status", "").strip()
        if not success and status not in INVALID_CREDENTIALS:
            return None
        domain = fields.get("targetdomainname", "").strip()
        if domain not in {"", "-"} and "\\" not in account and "@" not in account:
            account = f"{domain}\\{account}" if account else ""
    elif event.source == "ecar" and event.object_type == "user_session":
        scope = fields.get("logon_type", "")
        outcome = fields.get("outcome", "")
        if scope not in {"3", "10"} or event.action not in {"login", "logon"}:
            return None
        success = outcome in {"success", "successful"}
        if not success and fields.get("status", "") not in INVALID_CREDENTIALS:
            return None
        domain = fields.get("target_domain", "").strip()
        if domain not in {"", "-"} and "\\" not in account and "@" not in account:
            account = f"{domain}\\{account}" if account else ""
    elif (event.source == "syslog" and fields.get("ssh_clock") == "absolute" and
          fields.get("ssh_method") in {"password", "keyboard-interactive", "keyboard-interactive/pam"}):
        success = fields["ssh_result"] == "accepted"
        host = event.path.rpartition("/")[0] + "|" + fields["syslog_hostname"]
        if fields.get("journal_machine"):
            host += "|" + fields["journal_machine"]
        scope = "ssh"
    else:
        return None
    username = account.rsplit("\\", 1)[-1].split("@", 1)[0]
    if not username or username.endswith("$") or username in {
        "-", "anonymous logon", "system", "local service", "network service",
    }:
        return None
    try:
        address = ipaddress.ip_address(source.strip("[]"))
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        return None
    return AuthAttempt(host, str(address), account, scope, event.timestamp, success,
                       fields.get("ssh_peer_port", "") if scope == "ssh" else "",
                       scope == "ssh" and fields.get("ssh_invalid_user") == "true",
                       _timestamp(fields.get("syslog_received", "")) if scope == "ssh" else None)


def refine_ssh_failures(records, web_requests, flow_witnesses):
    """Identify sustained password guessing across nonexistent accounts, even without a login."""
    groups = defaultdict(list)
    for row, attempt in records:
        if attempt.scope == "ssh" and not attempt.success and attempt.peer_port:
            groups[attempt.host, attempt.source_ip].append((row, attempt))
    active = {}
    for key, group in groups.items():
        if len(group) < 24:
            continue
        group.sort(key=lambda pair: (pair[1].timestamp, pair[1].account, int(pair[1].peer_port), pair[0].ident))
        ports = Counter()
        start = 0
        intervals = []
        stamps = []
        for end, (_, current) in enumerate(group):
            ports[current.peer_port] += 1
            while current.timestamp - group[start][1].timestamp > 120:
                expired = group[start][1]
                ports[expired.peer_port] -= 1
                if not ports[expired.peer_port]:
                    del ports[expired.peer_port]
                start += 1
            if end - start + 1 < 24 or len(ports) < 16:
                continue
            # Password dictionaries often finish one account before moving to the next.
            # Merge only overlapping, independently dense intervals on this host and peer.
            if intervals and start <= intervals[-1][1]:
                intervals[-1][1] = end
            else:
                intervals.append([start, end])
        for left, right in intervals:
            burst = group[left:right + 1]
            invalid_accounts = {attempt.account for _, attempt in burst if attempt.invalid_account}
            if len(invalid_accounts) < 4:
                continue
            confirmed = flow_witnesses.corroborate(burst)
            accounts = defaultdict(list)
            for hit, attempt in burst:
                accounts[attempt.account].append((hit, attempt))
            supported = False
            for failures in accounts.values():
                witnesses = [(r, a) for r, a in failures if r.ident in confirmed] if confirmed else failures
                if not witnesses:
                    continue
                first, initial = witnesses[0]
                # A distinct client socket supplies independent evidence of retrying this account.
                repeat = next(((r, a) for r, a in reversed(witnesses) if a.peer_port != initial.peer_port), None)
                if repeat is None:
                    continue
                supported = True
                for hit, _ in ((first, initial), repeat):
                    hit.corroborated_signals.append(("TA0006", 84, "multi-account-ssh-password-guessing"))
                    hit.review_note = (f"sshd recorded {len(failures)} password failures for this account "
                                       f"during a burst spanning {len(invalid_accounts)} nonexistent accounts.")
                    if confirmed:
                        hit.review_note += " A separate TCP flow covers the observed client socket and time."
            if supported:
                stamps.extend(attempt.timestamp for hit, attempt in burst if not confirmed or hit.ident in confirmed)
        if stamps:
            active[key] = stamps
    for row, (scope, path, _, scanner, _) in web_requests:
        if not scanner or row.source != "web" or not row.host_identity:
            continue
        endpoint = scope[0].rpartition("/")[0] + "|" + row.host_identity
        stamps = active.get((endpoint, scope[2]))
        if stamps:
            pos = bisect_left(stamps, row.timestamp - 600)
            if pos < len(stamps) and stamps[pos] <= row.timestamp + 600:
                row.corroborated_signals.append(("TA0043", 82, "web-scanner-request-near-credential-guessing"))


def refine_authentication(records: list[tuple[Observation, AuthAttempt]]) -> None:
    """Use only the first corroborated success and a bounded sample of failures."""
    groups: dict[tuple[str, str, str], list[tuple[Observation, AuthAttempt]]] = defaultdict(list)
    for row, attempt in records:
        groups[attempt.host, attempt.source_ip, attempt.scope].append((row, attempt))
    for group in groups.values():
        recent: deque[tuple[Observation, AuthAttempt]] = deque()
        account_counts: Counter[str] = Counter()
        promoted_accounts: set[str] = set()
        for row, attempt in sorted(group, key=lambda pair: (
            pair[1].timestamp, pair[1].success, pair[0].ident,
        )):
            while recent and attempt.timestamp - recent[0][1].timestamp > FAILURE_WINDOW:
                _, expired = recent.popleft()
                account_counts[expired.account] -= 1
                if not account_counts[expired.account]:
                    del account_counts[expired.account]
            if not attempt.success:
                recent.append((row, attempt))
                account_counts[attempt.account] += 1
                continue
            if (attempt.account in promoted_accounts or len(account_counts) < MIN_ACCOUNTS or
                    attempt.account not in account_counts):
                continue
            distinct = {}
            for failure, failed_attempt in reversed(recent):
                distinct.setdefault(failed_attempt.account, failure)
            hit = distinct.pop(attempt.account)
            promoted_accounts.add(attempt.account)
            row.signals.append(("TA0006", 84, "remote-login-after-credential-failure-burst"))
            hit.signals.append(("TA0006", 87, "remote-credential-failure-burst"))
            for failure in list(distinct.values())[:MAX_FAILURE_EVIDENCE - 1]:
                failure.signals.append(("TA0006", 79, "remote-credential-failure-burst"))
