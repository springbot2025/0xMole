"""Detect broad directory enumeration from process-attributed file telemetry."""

from collections import Counter, defaultdict
from ntpath import normcase, normpath

from ..correlation import process_identity, timestamp
from ..scoring import CORRELATION_SECONDS


_WINDOW_SECONDS = 1
_MIN_QUERIES = 512
_MIN_DISTINCT_PATHS = 256


def find_directory_enumeration(events, index, add):
    groups = defaultdict(list)
    for event in events:
        if event.event_type != "file" or event.raw.get("action") != "QUERY_DIRECTORY":
            continue
        path = event.raw.get("FilePath")
        if (isinstance(path, str) and path.strip() not in ("", "-")
                and (identity := process_identity(event)) and (when := timestamp(event)) is not None):
            groups[identity].append((when, normcase(normpath(path)), event))

    for (machine, guid), observations in groups.items():
        if len(observations) < _MIN_QUERIES:
            continue
        observations.sort(key=lambda row: (row[0], row[2].filepath, row[2].linenumber, row[2].physical_id))
        paths = Counter()
        left = 0
        best = None
        best_size = (0, 0)
        for right, (when, path, _) in enumerate(observations):
            paths[path] += 1
            while when - observations[left][0] >= _WINDOW_SECONDS:
                old_path = observations[left][1]
                paths[old_path] -= 1
                if paths[old_path] == 0:
                    del paths[old_path]
                left += 1
            size = (len(paths), right - left + 1)
            if size[0] >= _MIN_DISTINCT_PATHS and size[1] >= _MIN_QUERIES and size > best_size:
                best, best_size = (left, right + 1), size
        if best is None:
            continue

        by_path = {}
        left, right = best
        for _, path, event in observations[left:right]:
            by_path.setdefault(path, event)
        distinct = list(by_path.values())
        primary = distinct[len(distinct) // 2]
        context = distinct[3 * len(distinct) // 4]
        owner = index.owner(primary, CORRELATION_SECONDS)
        reason = f"同一进程实例在 1 秒内查询目录 {best_size[1]} 次，涉及 {best_size[0]} 个不同路径"
        add(primary, 0.82, "directory_enumeration", reason, tactics=["TA0009"],
            action=f"directory:{machine}:{guid}", evidence=[owner, context] if owner else [context])
        if owner:
            add(owner, 0.86, "directory_enumeration", reason, tactics=["TA0009"], evidence=[primary, context])
