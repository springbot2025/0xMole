"""Inspect NTFS rename pairs and independently completed cloud-client operations."""
import ast
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
import math
import ntpath
import re


DOCUMENT = {".doc",".docx",".xls",".xlsx",".ppt",".pptx",".pdf",".odt",".ods",".odp",".csv"}
MEDIA = {".jpg",".jpeg",".png",".gif",".bmp",".webp",".mp3",".wav",".flac",".mp4",".avi",".mkv",".mov"}
HEADER = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{1,6} [-+]\d{4}) INFO pid=(\d{1,10}) "
                    r"\d{1,10}:(LocalWatcher|Worker-\d+)\s+common\.(aggregator|workers):\d+\s+(.+)$")
STRING = r"""(?:'(?:\\.|[^'\\\r\n])*'|"(?:\\.|[^"\\\r\n])*")"""
QUOTED = "u?" + STRING
FIELDS = re.compile(r"(?:^|, )([a-z_]+)=("+QUOTED+r"|<[^<>\r\n]+>|[^,]+)")
CHANGE = re.compile(r"ImmutableChange\(Direction\.UPLOAD, Action\.(CREATE|DELETE), "
                    r"((?:"+STRING+r"""|[^()'"\r\n])+)\)""")
WATCH = re.compile(r"-+> Received event RawEvent\((CREATE|DELETE), (.+)\) None")


def number(value, bits=64, allow_zero=False):
    if type(value) is int:
        n=value
    elif isinstance(value,str) and re.fullmatch(r"(?:0x[0-9a-fA-F]{1,16}|[0-9]{1,20}L?)",value):
        value=value.removesuffix("L")
        n=int(value,16 if value.startswith("0x") else 10)
    else:
        return None
    return n if (0 if allow_zero else 1) <= n < 1<<bits else None


def text_operand(raw):
    if not raw or len(raw)>1200 or not re.fullmatch(QUOTED,raw):
        return ""
    try:
        value=ast.literal_eval(raw)
    except (ValueError,SyntaxError):
        return ""
    return value.casefold() if isinstance(value,str) and not any(c in value for c in "\n\r\0") else ""


def basename(value):
    return bool(value and value not in {".",".."} and len(value)<=255 and not any(c in value for c in '\\/:<>|?*\r\n\0"'))


NATIVE_USN = {"FileReferenceNumber":"file_reference", "ParentFileReferenceNumber":"parent_file_reference",
              "Usn":"usn", "USN":"usn", "Reason":"reason_mask","FileAttributes":"file_attributes",
              "FileName":"file_name","TimeStamp":"timestamp","VolumeId":"volume_id"}


def journal_fields(raw):
    if "reason_mask" in raw:
        return None if any(native in raw and key in raw and raw[key]!=raw[native]
                           for native,key in NATIVE_USN.items()) else raw
    if "FileReferenceNumber" not in raw or "Reason" not in raw:
        return None
    fields={}
    for native,key in NATIVE_USN.items():
        if native in raw:
            if key in fields and fields[key]!=raw[native] or key in raw and raw[key]!=raw[native]:
                return None
            fields[key]=raw[native]
    return fields


def journal_time(event,fields):
    if event.timestamp is not None:
        return event.timestamp
    ft=number(fields.get("timestamp"))
    if ft and 116444736000000000 < ft < 200000000000000000:
        return (ft-116444736000000000)/10000000
    return None


def directory(path):
    path=path.removeprefix("\\\\?\\")
    if not re.fullmatch(r'[a-z]:\\[^:*?"<>|\r\n]+',path) or any(p in {"",".",".."} for p in path[3:].split("\\")):
        return ""
    return path


@dataclass(frozen=True, slots=True)
class File:
    ident: str
    host: str
    stamp: float
    ino: int
    parent: int
    name: str
    action: str
    stream: str
    usn: int = 0
    size: int | None = None
    pid: str = ""
    directory: str = ""


def journal_event(ident,e,raw):
    stamp=journal_time(e,raw)
    if e.source != "json" or stamp is None:
        return None
    ino,parent,usn=(number(raw.get(k)) for k in ("file_reference","parent_file_reference","usn"))
    reason=number(raw.get("reason_mask"),32)
    attrs=number(raw.get("file_attributes"),32,True)
    name=raw.get("file_name")
    if (not all((ino,parent,usn,reason)) or attrs is None or attrs&0x10 or
            not isinstance(name,str) or not basename(name) or not e.host):
        return None
    # Ignore cumulative CLOSE variants of a rename, not the initial OLD/NEW pair.
    action={0x1000:"old",0x2000:"new"}.get(reason & 0x3000)
    if action and reason & 0x80000000:
        return None
    if action and reason & 0x307:
        action="changed"
    if not action:
        action="created" if reason == 0x100 else "changed" if reason & 0x307 else ""
    if not action:
        return None
    volume=raw.get("volume_id","")
    if not isinstance(volume,str) or len(volume)>128:
        return None
    return File(ident,e.host,stamp,ino,parent,name.casefold(),action,e.path+"\0"+volume,usn)


def cloud_events(ident,event,record):
    raw=record.get("raw_text")
    if (event.source!="text" or not event.host or not isinstance(raw,str) or len(raw)>8192 or
            ("LocalWatcher" not in raw and "Worker successfully completed" not in raw)):
        return []
    m=HEADER.fullmatch(raw.strip())
    if not m:
        return []
    try:
        stamp=datetime.strptime(m[1],"%Y-%m-%d %H:%M:%S,%f %z").timestamp()
    except ValueError:
        return []
    if int(m[2])==0:
        return []
    watcher=m[3]=="LocalWatcher"
    if watcher and m[4]=="aggregator" and (watch:=WATCH.fullmatch(m[5])):
        specs=[(watch[1],watch[2])]
    elif not watcher and m[4]=="workers" and m[5].startswith("Worker successfully completed [") and m[5].endswith("]"):
        body=m[5][len("Worker successfully completed ["):-1]
        matched=list(CHANGE.finditer(body))
        if not matched or len(matched)>24 or ", ".join(item[0] for item in matched)!=body:
            return []
        specs=[(item[1],item[2]) for item in matched]
    else:
        return []
    result=[]
    for operation,fields in specs:
        pairs=FIELDS.findall(fields)
        f=dict(pairs)
        if len(f)!=len(pairs) or ", ".join(k+"="+v for k,v in pairs)!=fields:
            return []
        ino,parent=number(f.get("ino")),number(f.get("parent_ino"))
        size=number(f.get("size"),64,True)
        path=directory(text_operand(f.get("path")))
        if not ino or not parent or not path:
            return []
        if watcher:
            path,name=ntpath.split(path)
            if not re.fullmatch(r"<[a-zA-Z0-9_.]+\.FALSE: 0>",f.get("is_cancelled","")):
                return []
            try:
                observed=float(f["time"])
                if not math.isfinite(observed) or abs(stamp-observed)>5:
                    return []
            except (KeyError,ValueError,OverflowError):
                return []
        else:
            name=text_operand(f.get("name"))
            if f.get("is_cancelled")!="False":
                return []
        if not basename(name) or (operation=="CREATE" and
                (size is None or size<=0 or f.get("is_dir" if watcher else "is_folder")!="False")):
            return []
        action=("watch-" if watcher else "upload-")+operation.lower()
        result.append(File(ident,event.host,stamp,ino,parent,name,action,event.path,size=size,pid=m[2],directory=path))
    return result


class NtfsCloud:
    def __init__(self):
        self.files=defaultdict(list)
        self.cloud=[]
        self.locked=[]
        self.directories=defaultdict(list)
        self.count=0

    def feed(self, ident, event, record):
        if self.count>65536:
            return
        if event.source=="json" and (record:=journal_fields(record)) is not None:
            attrs=number(record.get("file_attributes"),32,True)
            stamp=journal_time(event,record)
            if attrs is not None and attrs&0x10 and stamp is not None:
                name=record.get("file_name")
                ino,parent=[number(record.get(k)) for k in ("file_reference","parent_file_reference")]
                bits,usn=number(record.get("reason_mask"),32),number(record.get("usn"))
                volume=record.get("volume_id","")
                if (ino and parent and bits and usn and isinstance(name,str) and basename(name)
                        and isinstance(volume,str) and len(volume)<=128):
                    stream=event.path+"\0"+volume
                    if name.casefold() in {"burn","temporary burn folder"} and attrs&3==3:
                        action="optical-folder"
                    elif bits==0x100:
                        action="new-directory"
                    elif bits&0x3200:
                        action="changed-directory"
                    else:
                        return
                    self.directories[stream,ino].append(File(ident,event.host,stamp,ino,parent,name.casefold(),action,stream,usn))
                    self.count+=1
                return
            if f:=journal_event(ident,event,record):
                self.files[f.stream,f.ino].append(f)
                self.count+=1
        elif event.source=="text":
            items=cloud_events(ident,event,record)
            self.cloud.extend(items)
            self.count+=len(items)
        elif (event.source=="windows" and event.event_id=="133" and event.timestamp is not None and
                event.fields.get("provider")=="cdrom" and event.fields.get("channel")=="system"):
            device=event.fields.get("data","").strip().removeprefix("<string>").removesuffix("</string>")
            if re.fullmatch(r"\\device\\cdrom[0-9]+",device) and event.path.startswith("data/"):
                scope=event.path.split("/")[1]
                self.locked.append(File(ident,scope,event.timestamp,0,0,device,"device",event.path))
                self.count+=1

    def apply(self, rows, observation, review):
        if self.count>65536 or not (self.files or self.cloud or self.locked):
            return
        by_id={r.ident:r for r in rows}
        def mark(item,tactic,why,support=(),direct=True,note=""):
            if not direct and not review:
                return
            row=by_id.get(item.ident)
            if row is None:
                source="text" if item.pid else "windows" if item.action=="device" else "json"
                row=observation(item.ident,item.stamp,source,item.host,"file",(item.name,why),(),(),[],
                                review_only=not direct)
                by_id[item.ident]=row
                rows.append(row)
            score=88 if direct else 65
            hints=row.corroborated_signals if direct else row.review_signals
            if (tactic,score,why) not in hints:
                hints.append((tactic,score,why))
            role="cloud-client" if item.pid else "optical-device" if item.action=="device" else "ntfs-rename"
            row.review_activity=(item.name,why)
            row.review_note=note
            row.review_role=role
            row.review_group=(role,item.host,item.stream,str(item.parent))
            row.witnesses=tuple(dict.fromkeys((*row.witnesses,*(s.ident for s in support if s.ident!=item.ident))))

        by_parent=defaultdict(list)
        creates=defaultdict(list)
        claimed=set()
        repeated=set()
        for history in self.files.values():
            for item in history:
                key=(item.host,item.stream,item.usn)
                if key in claimed:
                    repeated.add(key)
                claimed.add(key)
        for history in self.files.values():
            ordered=sorted(history,key=lambda r:r.usn)
            if any((r.host,r.stream,r.usn) in repeated for r in ordered):
                continue
            previous=None
            for item in ordered:
                if item.action=="created":
                    creates[item.host,item.ino,item.parent,item.name].append(item)
                if (previous and previous.action=="old" and item.action=="new" and previous.parent==item.parent
                        and 0<=item.stamp-previous.stamp<=4):
                    a,b=ntpath.splitext(previous.name),ntpath.splitext(item.name)
                    if a[1] in DOCUMENT and b[1] in MEDIA and a[0]!=b[0]:
                        by_parent[item.host,item.stream,item.parent].append((previous,item))
                previous=item
        clusters=[]
        for group in by_parent.values():
            batches=[]
            for pair in sorted(group,key=lambda p:p[1].stamp):
                if not batches or pair[1].stamp-batches[-1][0][1].stamp>120:
                    batches.append([])
                batches[-1].append(pair)
            for batch in batches:
                if (len(batch)>12 or len({b.ino for _,b in batch})!=len(batch) or
                        len({b.name for _,b in batch})!=len(batch)):
                    continue
                support=[x for pair in batch for x in pair]
                distinct=len({ntpath.splitext(b.name)[1] for _,b in batch})>=2
                if distinct:
                    clusters.append(batch)
                for a,b in batch:
                    for item in (a,b):
                        mark(item,"TA0005","NTFS recorded the original and new names of an office document renamed with a media extension",
                             support,direct=distinct,note="The two records share the full file and parent references. Content is not recorded.")

        by_names=defaultdict(list)
        for batch in clusters:
            by_names[batch[0][0].host,frozenset(r.name for _,r in batch)].append(batch)
        events=defaultdict(lambda:defaultdict(list))
        workers=defaultdict(list)
        for item in self.cloud:
            key=item.host,item.stream,item.pid,item.directory,item.ino,item.parent,item.name
            events[key][item.action].append(item)
            if item.action=="upload-create":
                workers[item.ident].append((key,item))
        for creates_batch in workers.values():
            if len(creates_batch)<2 or len(creates_batch)>12:
                continue
            paths={k[:4] for k,_ in creates_batch}
            names={r.name for _,r in creates_batch}
            if len(paths)!=1 or len(names)!=len(creates_batch) or len({r.ino for _,r in creates_batch})!=len(names):
                continue
            sample=creates_batch[0][1]
            staged=[];removed=[]
            for key,uploaded in creates_batch:
                records=events[key]
                watchers=[w for w in records["watch-create"] if 0<=uploaded.stamp-w.stamp<=120 and w.size==uploaded.size]
                if len(watchers)!=1 or len(records["upload-create"])!=1:
                    break
                watcher=watchers[0]
                staged.append(watcher)
                deletes=[d for d in records["watch-delete"] if 0<d.stamp-uploaded.stamp<=1800]
                if len(deletes)==1:
                    done=[d for d in records["upload-delete"] if 0<=d.stamp-deletes[0].stamp<=120]
                    if len(done)==1:
                        removed.extend((deletes[0],done[0]))
            if len(staged)!=len(creates_batch) or max(w.stamp for w in staged)-min(w.stamp for w in staged)>10:
                continue
            first_observed=min(w.stamp for w in staged)
            candidates=[b for b in by_names.get((sample.host,frozenset(names)),())
                        if 0<=first_observed-max(r.stamp for _,r in b)<=600]
            # Copies acquire new NTFS references. Match each destination watcher to
            # its own journal CREATE and require an entire uniquely matching rename batch.
            direct=False
            if len(candidates)==1:
                batch=candidates[0]
                def destination_matches(watcher):
                    local=[c for c in creates[watcher.host,watcher.ino,watcher.parent,watcher.name]
                           if abs(c.stamp-watcher.stamp)<=2]
                    if local:
                        return len(local)==1 and local[0].stream==batch[0][0].stream
                    return any(r.ino==watcher.ino and r.parent==watcher.parent and r.name==watcher.name
                               for _,r in batch)
                direct=all(destination_matches(watcher) for watcher in staged)
            if not direct and len(removed)!=2*len(staged):
                continue
            support=list(staged)+[sample]+removed
            if direct:
                support.extend(x for pair in candidates[0] for x in pair)
            note=("The paired filenames match a recent rename batch. Cloud and local destination IDs agree. "
                  "A source and a copied destination can have different file references." if direct else
                  "The client completed an upload and a later removal. Sensitivity, ownership and authorization are unknown.")
            for item in staged:
                mark(item,"TA0009" if direct else "","Cloud client observed creation of this file in its watched local directory",
                     support,direct,note)
            mark(sample,"TA0010" if direct else "","Cloud worker reported successful UPLOAD CREATE for the matched local files",
                 support,direct,note)
            for item in removed:
                desc=("Local watcher observed deletion of the uploaded file" if item.action=="watch-delete"
                      else "Cloud worker reported successful UPLOAD DELETE for the matched item")
                mark(item,"TA0005" if direct else "",desc,support,direct,note)

        # The directory reference is scoped to its own journal. A generic lock
        # alone cannot establish an optical write or the files present on the medium.
        if review and self.directories and clusters:
            stages=defaultdict(list)
            for origins in creates.values():
                for src in origins:
                    stages[src.host].append(src)
            for records in stages.values():
                records.sort(key=lambda s:s.stamp)
            for lock in self.locked:
                recent=[b for b in clusters if b[0][0].host==lock.host and
                        0<lock.stamp-b[-1][1].stamp<=172800]
                if not recent:
                    continue
                names={f.name for b in recent for _,f in b}
                support=[]
                candidates=stages[lock.host]
                lo=bisect_left(candidates,lock.stamp-420,key=lambda s:s.stamp)
                hi=bisect_right(candidates,lock.stamp,key=lambda s:s.stamp)
                if hi-lo>1024:
                    continue
                for src in candidates[lo:hi]:
                    parent=src.parent
                    for _ in range(4):
                        directory=self.directories.get((src.stream,parent),())
                        burns=[d for d in directory if d.action=="optical-folder" and abs(d.stamp-lock.stamp)<=7200]
                        if burns and all(d.action=="optical-folder" for d in directory):
                            support.append((src,burns[0]))
                            break
                        prior=[d for d in directory if d.usn<src.usn]
                        if not prior:
                            break
                        previous=max(prior,key=lambda d:d.usn)
                        if previous.action!="new-directory" or src.stamp-previous.stamp>420:
                            break
                        parent=previous.parent
                linked=[pair for pair in support if pair[0].name in names]
                if linked and len({src.ino for src,_ in support})>=2:
                    mark(lock,"","System cdrom 133 recorded exclusive device access after files appeared under the hidden Burn directory",
                         [*linked[0],*(src for src,_ in support[:4])],False,
                         "At least one staged basename also occurred in a preceding rename batch. File bytes and burn completion are unverified.")
