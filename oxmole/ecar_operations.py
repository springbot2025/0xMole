"""Correlate eCAR's native actor and file identities even when process birth is absent."""

from collections import defaultdict
import ntpath

from .ecar_identity import _uuid


PERFORMER = "same-native-performer"
FILE_READ = "created-file-read"


def review_keys(event, record):
    e = event
    if e.source != "ecar" or e.timestamp is None:
        return ()
    host = e.fields.get("hostname") or e.fields.get("computer")
    source = record.get("_source_path")
    if not host or not isinstance(source, str) or not source or len(source) > 1024:
        return ()
    role = (e.object_type, e.action)
    scope = (source, host)
    keys = []
    subject = _uuid(e.fields.get("actorid", ""))
    if subject and role in {
        ("shell", "command"),
        ("process", "create"),
        ("process", "open"),
    }:
        image = e.parent if role == ("process", "create") else e.image
        if image and ntpath.isabs(image) and len(image) < 512:
            keys.append(
                ("ecar-operation-actor", *scope, subject, ntpath.normcase(image), *role)
            )
    obj = _uuid(e.fields.get("objectid", ""))
    if (
        obj
        and e.object_type == "file"
        and e.action in {"create", "read", "write", "delete", "rename", "modify"}
    ):
        path = e.target
        keys.append(
            ("ecar-operation-file", *scope, obj, ntpath.normcase(path), e.action)
        )
    return tuple(keys)


def observations(rows):
    actors, files = defaultdict(list), defaultdict(list)
    overflow = set()
    for index, row in enumerate(rows):
        for key in row.review_keys:
            if key[0] == "ecar-operation-actor":
                table, group, fact = actors, key[:-2], tuple(key[-2:])
            elif key[0] == "ecar-operation-file":
                table, group, fact = files, key[:-2], tuple(key[-2:])
            else:
                continue
            if group in overflow or row.timestamp is None:
                continue
            members = table[group]
            if len(members) >= 128:
                overflow.add(group)
                del table[group]
            else:
                members.append((row.timestamp, index, fact))

    out = defaultdict(dict)

    def link(left, right, relation):
        if rows[left].ident != rows[right].ident:
            out[left][right] = out[right][left] = relation

    for group in actors.values():
        commands = [(t, i) for t, i, role in group if role == ("shell", "command")]
        for t, i, role in group:
            if role == ("shell", "command"):
                continue
            nearest = sorted(
                (abs(t - stamp), other)
                for stamp, other in commands
                if abs(t - stamp) <= 900
            )
            for _, other in nearest[:2]:
                link(i, other, PERFORMER)
    for group in files.values():
        # Same native object *and* spelling, adjacent lifecycle operation and
        # strictly ordered clock. Any mutation starts a different interval.
        last = None
        times = defaultdict(int)
        for stamp, _, _ in group:
            times[stamp] += 1
        for t, i, (path, action) in sorted(group):
            if times[t] != 1 or not path or not ntpath.isabs(path):
                last = None
                continue
            if action == "create":
                last = (t, i, path)
            elif action == "read":
                if last and last[2] == path and 0 < t - last[0] <= 3600:
                    link(last[1], i, FILE_READ)
            else:
                last = None
    return out
