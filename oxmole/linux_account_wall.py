"""Join RFC3164 account events inside one file without assigning a year or timezone."""
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone


def _clock_compatible(stamp, local):
    """A civil offset may explain the short event gap; never choose an offset or publish UTC."""
    epoch = datetime.fromtimestamp(stamp, timezone.utc)
    for quarter in range(-48, 57):
        wall = epoch + timedelta(minutes=15 * quarter)
        day = date(2000, wall.month, wall.day).timetuple().tm_yday
        if day == local.local[1]:
            seconds = wall.hour * 3600 + wall.minute * 60 + wall.second + wall.microsecond / 1e6
            if -1 < local.clock - seconds <= 20:
                return True
    return False


def _bridge(created, native, operands):
    argv = defaultdict(list)
    starts, changes = [], []
    for p in native:
        if p.kind == "SYSCALL":
            starts.append(p)
        elif p.kind in {"EXECVE", "PROCTITLE"}:
            argv[p.key].append(p)
        elif p.kind in {"ADD_USER", "invalid", "boundary"}:
            changes.append(p)
    matches = [p for p in starts if p.pid == created.pid]
    if len(matches) != 1:
        return ()
    start = matches[0]
    words = argv[start.key]
    if (not words or len({w.kind for w in words}) != len(words) or len({w.actor for w in words}) != 1
            or not (target := operands(words[0].actor)) or target[0] != created.user
            or target[1] and target[1] != created.uid or target[2] and target[2] != created.detail
            or not _clock_compatible(start.clock, created)):
        return ()
    if any(p != start and any(w.actor[-1] == created.user for w in argv[p.key]) for p in starts):
        return ()
    results = [r for r in changes if r.pid == start.pid or r.user == created.user or
               not r.user and (r.uid == created.uid or not r.uid and r.kind == "boundary")]
    if len(results) > 1:
        return ()
    if results:
        r = results[0]
        if (r.kind != "ADD_USER" or r.pid != start.pid or r.detail != start.detail or r.key[:4] != start.key[:4]
                or r.actor != start.actor or not 0 <= r.clock - start.clock <= 20 or int(r.key[-1]) <= int(start.key[-1])
                or any(a and b and a != b for a,b in zip(start.login, r.login))
                or r.user and r.user != created.user or r.uid and r.uid != created.uid):
            return ()
    elif not target[1] or target[1] != created.uid:
        return ()
    return start, words, results, target


def wall_chains(local, native, operands):
    streams = defaultdict(list)
    for p in local:
        streams[p.local[0]].append(p)
    for stream in streams.values():
        for ci, created in enumerate(stream):
            if created.kind != "new-user":
                continue
            # The original reader yields sorted physical positions within each file.
            # An unidentified year leaves same-name recreations or PID reuse ambiguous.
            changes = [p for p in stream if p.kind in {"new-user", "boundary", "invalid"} and
                       (p.user == created.user or p.pid == created.pid or not p.user)]
            if changes != [created]:
                continue
            logins = [(i,p) for i,p in enumerate(stream) if p.kind == "accepted" and
                      p.user == created.user and p.local == created.local and 0 <= p.clock - created.clock <= 900]
            if not logins:
                continue
            ai, auth = min(logins, key=lambda v: (v[1].clock, v[0]))
            if ai <= ci:
                continue
            same_pid = [(i,p) for i,p in enumerate(stream) if p.pid == auth.pid and p.local == created.local]
            if sum(p.kind == "accepted" for _,p in same_pid) != 1:
                continue
            sessions = [(i,p) for i,p in same_pid if p.kind == "session"]
            opened = None
            if sessions:
                if len(sessions) != 1:
                    continue
                oi, candidate = sessions[0]
                if (oi <= ai or candidate.user != auth.user or candidate.uid and candidate.uid != created.uid
                        or not 0 <= candidate.clock - auth.clock <= 30):
                    continue
                opened = candidate
            # A date discontinuity or local clock rollback inside the observed file
            # segment invalidates order even when its endpoints look plausible.
            segment = stream[ci:(sessions[0][0] if opened else ai) + 1]
            if any(p.local != created.local for p in segment) or any(a.clock > b.clock for a,b in zip(segment, segment[1:])):
                continue
            witnesses = [auth, opened] if opened else [auth]
            if bridge := _bridge(created, native, operands):
                start, words, results, target = bridge
                witnesses = [start, *words, *results, *witnesses]
            else:
                start = created
                target = created.user, created.uid, created.detail, "ordinary"
            if len({p.ident for p in [created, *witnesses]}) == len(witnesses) + 1:
                yield created, start, witnesses, target, created.uid, auth, opened
