"""Expose paired sudo credential-store requests to review without claiming a file read."""

from collections import defaultdict

from .native_linux_audit import _credential_store, _read_target


def refine_sudo_credentials(records):
    commands, sessions = defaultdict(list), defaultdict(list)
    for row, fact in records:
        if not fact.audit_event or fact.role not in {"sudo-cmd", "sudo-root", "review-sudo-cmd", "review-sudo-root"}:
            continue
        scope = (*fact.audit_event[:4], fact.account_session, fact.pid, fact.tty)
        bucket = commands if fact.role.endswith("-cmd") else sessions
        if len(bucket[scope]) <= 32:
            bucket[scope].append((row, fact))

    for scope, requests in commands.items():
        starts = sessions.get(scope, ())
        if not starts or max(len(starts), len(requests)) > 32:
            continue
        for row, cmd in requests:
            if row.review_group:
                continue
            _, tool, *rest = cmd.command
            if tool not in {"cat", "head", "tail", "unshadow"}:
                continue
            target = _read_target(tool, (tool, *rest))
            if not _credential_store(target):
                continue
            matches = [(r, s) for r, s in starts if cmd.serial < s.serial and 0 <= s.stamp - cmd.stamp <= 2]
            if len(matches) != 1:
                continue
            witness, start = matches[0]
            if witness.review_group or sum(
                c.serial < start.serial and 0 <= start.stamp - c.stamp <= 2 for _, c in requests
            ) != 1:
                continue
            group = ("native-audit-operation", cmd.host, row.ident)
            row.audit_event = cmd.audit_event
            row.review_group = group
            row.review_role = "sudo-credential-file-request"
            row.review_note = ("Audit USER_CMD records a non-root user's explicit protected-file request. "
                               "The same sudo PID opened a root PAM session. A file open or returned data is unverified.")
            row.review_signals.append(("TA0006", 78, "sudo-credential-file-request"))
            row.review_activity = (tool + " requested by sudo", target)
            row.witnesses = (witness.ident,)
            witness.audit_event = start.audit_event
            witness.review_group = group
            witness.review_role = "sudo-root-session"
            witness.review_activity = ("sudo PAM session opened", "root")
            witness.review_note = "This separately indexed event confirms a root session for the requesting sudo PID."
