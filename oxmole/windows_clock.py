"""Calibrate an NXLog host's explicitly local event clock against that host's native Sysmon UTC events."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import json

from .windows_json import HOST, UTC_DATA, number


def naive_seconds(value):
    if not isinstance(value, str) or not UTC_DATA.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


@dataclass(frozen=True, slots=True)
class EventClock:
    utc: str


class HostClocks:
    def __init__(self):
        self.points = defaultdict(dict)
        self.timelines = {}

    def add(self, directory, record):
        if (record.get("SourceModuleType") != "im_msvistalog" or
                record.get("SourceName") != "Microsoft-Windows-Sysmon" or
                record.get("Channel") != "Microsoft-Windows-Sysmon/Operational"):
            return
        host, seq = record.get("Hostname"), number(record.get("RecordNumber"), 2**64-1)
        if not isinstance(host,str) or not HOST.fullmatch(host) or not seq:
            return
        local, utc = (naive_seconds(record.get(name)) for name in ("EventTime","UtcTime"))
        if local is None or utc is None:
            return
        offset = round((utc-local)/60)*60
        if abs(offset)>14*3600 or abs(utc-local-offset)>2:
            return
        points = self.points[directory,host.casefold()]
        prior = points.get(local)
        if prior is None:
            points[local] = offset, seq
        elif prior[0] != offset:
            points[local] = None, ""
        elif seq < prior[1]:
            points[local] = offset, seq

    def finish(self):
        for scope, points in self.points.items():
            times = sorted(points)
            if len(times)<2:
                continue
            offsets = [points[t][0] for t in times]
            changes = [i for i in range(1,len(times)) if offsets[i] != offsets[i-1]]
            self.timelines[scope] = times, offsets, [points[t][1] for t in times], changes
        self.points.clear()

    def resolve(self, directory, record):
        if record.get("SourceModuleType")!="im_msvistalog" or not isinstance(record.get("Hostname"),str):
            return None
        scope = self.timelines.get((directory,record["Hostname"].casefold()))
        if not scope:
            return None
        local = naive_seconds(record.get("EventTime"))
        if local is None:
            return None
        times, offsets, seqs, changes = scope
        a, b = bisect_left(times,local)-1, bisect_right(times,local)
        if a<0 or b==len(times) or max(local-times[a],times[b]-local)>300 or seqs[a]==seqs[b]:
            return None
        left, right = bisect_left(times,local-300), bisect_right(times,local+300)-1
        if offsets[a] is None or bisect_right(changes,left) < bisect_right(changes,right):
            return None
        return EventClock(datetime.fromtimestamp(local+offsets[a], timezone.utc).isoformat())


def read_clocks(grouped, paths, known_tables):
    clocks = HostClocks()
    for key, selected in grouped.items():
        file, source = paths[key]
        if file.suffix.casefold() not in {".json",".jsonl",".ndjson"} or file.stem.casefold() in known_tables or file.stem.casefold()=="ecar":
            continue
        # Restrict calibration evidence to indexed physical rows. Skip JSON decoding for
        # records which cannot contain a Windows event/UTC clock pair.
        last = max(n for n,_ in selected)
        wanted = None
        directory = source.rpartition("/")[0]
        with file.open("rb") as stream:
            for n,line in enumerate(stream,1):
                if n > last:
                    break
                if b'im_msvistalog' not in line or b'Microsoft-Windows-Sysmon' not in line or b'UtcTime' not in line:
                    continue
                if wanted is None:
                    wanted = {position for position,_ in selected}
                if n not in wanted:
                    continue
                try:
                    record = json.loads(line)
                except (ValueError,UnicodeDecodeError):
                    continue
                if isinstance(record,dict):
                    clocks.add(directory,record)
    clocks.finish()
    return clocks
