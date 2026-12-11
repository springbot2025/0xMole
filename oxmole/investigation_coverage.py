"""Route independent native observations to model review, including scenes without alerts."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from heapq import nsmallest
import re


DOCUMENT_IMAGE = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|jpe?g|png|txt)\.(?:exe|com|scr)$", re.I)
REVIEW_MIME = ("executable", "dosexec", "portable-executable", "application/x-ms", "application/zip",
               "application/x-7z", "application/x-rar", "application/octet-stream")
PROFILE_PROGRAM = re.compile(r"(?:/users/[^/]+/|/windows/temp/|/programdata/|^/(?:tmp|var/tmp|dev/shm)/)")
SENSITIVE = re.compile(r"(?:^/etc/(?:shadow|sudoers)(?:$|[.\/])|/\.ssh/(?:authorized_keys|id_[^/]+)$"
                       r"|/windows/system32/config/(?:sam|security)$|/currentversion/run(?:once)?/)")


def _path(value):
    return value.lower().replace("\\", "/")


def _effect_packets(reviewer, used):
    """Start at the observed object, then resolve its owner through native process evidence."""
    def candidates():
        for i, row in enumerate(reviewer.rows):
            if (row.kind not in {"registry", "12", "13", "14", "file"} or
                    row.source not in {"windows", "ecar", "linux-sysmon"} or row.timestamp is None):
                continue
            if SENSITIVE.search(_path(row.activity[1])):
                yield (0 if PROFILE_PROGRAM.search(_path(row.activity[0])) else 1), row.ident, i

    for priority, _, i in nsmallest(128, candidates()):
        effect = reviewer.rows[i]
        roots = [j for j, relation in reviewer.paths.neighbors(i).items()
                 if relation == "process-effect" and reviewer.rows[j].kind == "process"]
        if len(roots) != 1 or {roots[0], i} <= used:
            continue
        root = roots[0]
        if (_path(reviewer.rows[root].activity[0]) != _path(effect.activity[0])
                or reviewer.paths.neighbors(root).get(i) != "process-effect"):
            continue
        yield priority, effect.ident, "protected-object", [root, i]


def _windows_packets(reviewer, used):
    # First restrict file lookups to programs actually started in this scene.
    # Lots of unrelated file writes should not evict an observed execution.
    starts = defaultdict(list)
    for j, r in enumerate(reviewer.rows):
        if r.source in {"windows", "ecar"} and r.kind == "process" and r.timestamp is not None:
            image = _path(r.activity[0])
            if image.endswith((".exe", ".com", ".scr")) and "/" in image:
                starts[r.host, image].append((r.timestamp, j))
    if not starts:
        return
    changes = defaultdict(list)
    writes = {"create", "write", "file-create", "modify", "rename", "file-rename"}
    mutations = writes | {"unlink", "remove", "delete", "file-delete", "truncate"}
    for i, r in enumerate(reviewer.rows):
        if (r.source not in {"windows", "ecar"} or r.kind != "file" or r.timestamp is None
                or r.operation not in mutations):
            continue
        path = _path(r.activity[1])
        if (r.host, path) in starts:
            changes[r.host, path].append((r.timestamp, i))

    for key, versions in changes.items():
        target = key[1]
        if any(folder in target for folder in ("/windows/winsxs/", "/windows/servicing/", "/windows/installer/")):
            continue
        versions.sort()
        launched = sorted(starts[key])
        for when, launch in launched:
            lo = bisect_left(versions, (when - 420, -1))
            hi = bisect_right(versions, (when, len(reviewer.rows)))
            if hi != lo + 1 or versions[lo][0] >= when:
                continue
            stamp, i = versions[lo]
            file = reviewer.rows[i]
            if file.operation not in writes or _path(file.activity[0]) == target:
                continue
            begin = bisect_left(launched, (stamp, -1))
            end = bisect_right(launched, (stamp + 420, len(reviewer.rows)))
            if end != begin + 1:
                continue
            links = reviewer.paths.neighbors(i)
            if links.get(launch) != "write-execute" or reviewer.paths.neighbors(launch).get(i) != "write-execute":
                continue
            source = _path(file.activity[0])
            roots = [j for j, rel in links.items() if rel == "process-effect" and reviewer.rows[j].kind == "process"
                     and _path(reviewer.rows[j].activity[0]) == source]
            members = [i, launch, *(roots if len(roots) == 1 else [])]
            if not set(members) <= used:
                rank = 0 if DOCUMENT_IMAGE.search(source) or DOCUMENT_IMAGE.search(target) else 1
                yield rank, file.ident, members


def _review_streams(rows, limit=8192):
    # Match the interesting application evidence before applying the memory bound.
    # Then look up *all* observations of each retained key, including duplicates whose
    # MIME was unreported. Those duplicates make the attribution ambiguous.
    ranks = {}
    for r in rows:
        if r.kind not in {"http", "files"} or r.timestamp is None or not r.review_keys:
            continue
        description = " ".join(r.activity).lower()
        rank = next((i for i, mime in enumerate(REVIEW_MIME) if mime in description), None)
        if rank is None:
            continue
        for key in r.review_keys:
            if len(key) == 4 and key[0] == "zeek-file-response":
                value = (rank, r.timestamp, key)
                if key not in ranks or value < ranks[key]:
                    ranks[key] = value
        if len(ranks) >= 2*limit:
            ranks = {v[-1]: v for v in nsmallest(limit, ranks.values())}
    selected = (ranks if len(ranks) <= limit else {v[-1]: v for v in nsmallest(limit, ranks.values())})
    return {k: [] for k in selected}


def coverage_packets(reviewer, used, limit):
    if limit <= 0:
        return []
    candidates = [(rank, ident, "write-execute", members) for rank, ident, members in _windows_packets(reviewer, used)]
    candidates.extend(_effect_packets(reviewer, used))
    streams = _review_streams(reviewer.rows)
    process_sockets = {}
    for i, row in enumerate(reviewer.rows):
        for key in row.review_keys:
            if key and key[0] == "review-process-sockets":
                if key in process_sockets or len(process_sockets) < 8192:
                    members = process_sockets.setdefault(key, [])
                    if len(members) < 5:
                        members.append(i)
        if row.kind not in {"http", "files"} or row.timestamp is None:
            continue
        for key in row.review_keys:
            if key in streams:
                s = streams[key]
                if len(s) < 3:
                    s.append(i)
    for pair in streams.values():
        if len(pair) != 2 or set(pair) <= used:
            continue
        left, right = (reviewer.rows[i] for i in pair)
        if {left.kind, right.kind} != {"files", "http"} or abs(left.timestamp - right.timestamp) > 120:
            continue
        details = " ".join((*left.activity, *right.activity)).casefold()
        if not any(m in details for m in REVIEW_MIME):
            continue
        candidates.append((1, min(left.ident, right.ident), "http-response-file", pair))
        for i, j in (pair, pair[::-1]):
            reviewer.neighbors(i)[j] = "http-response-file"
    for members in process_sockets.values():
        roots = [i for i in members if reviewer.rows[i].kind == "process"]
        effects = [i for i in members if reviewer.rows[i].kind == "flow"]
        if len(roots) != 1 or not 2 <= len(effects) <= 3 or set(members) <= used:
            continue
        root = roots[0]
        for i in effects:
            reviewer.neighbors(i)[root] = "process-permitted-socket"
            reviewer.neighbors(root)[i] = "process-permitted-socket"
        candidates.append((1, reviewer.rows[root].ident, "process-permitted-socket", [root, *effects]))
    groups, covered = [], set()
    def candidate_rank(item):
        row = reviewer.rows[item[3][0]]
        return (item[0], row.timestamp, row.host_identity or row.host, row.source, row.activity,
                item[2], item[1])
    ordered = sorted(candidates, key=candidate_rank)
    deferred = []
    for candidate in ordered:
        if candidate[2] in covered:
            deferred.append(candidate)
            continue
        if not any(reviewer.rows[i].ident not in reviewer.selected for i in candidate[3]):
            continue
        if any(set(candidate[3]) & set(group) for group in groups):
            continue
        groups.append(candidate[3])
        covered.add(candidate[2])
        if len(groups) == limit:
            return groups
    for _, _, _, members in deferred:
        if (any(reviewer.rows[i].ident not in reviewer.selected for i in members) and
                not any(set(members) & set(group) for group in groups)):
            groups.append(members)
        if len(groups) == limit:
            break
    return groups
